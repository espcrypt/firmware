#!/usr/bin/env python3
from __future__ import annotations

import os
import re
import struct
import subprocess
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "out"
KEY = ROOT / "keys" / "firmware-signing-key.pem"

CONFIG = tomllib.loads((ROOT / "config/firmware.toml").read_text())
TARGETS = CONFIG["variants"]
APP_OFFSET = CONFIG["layout"]["app_offset"]
APP_SIZE = CONFIG["layout"]["app_size"]
RECOVERY_SIZE = CONFIG["layout"]["recovery_size"]
FLASH_SIZE_MB = CONFIG["layout"]["flash_size_mb"]
OTA_SUFFIX = CONFIG["manager"]["ota_asset_suffix"]
FACTORY_SUFFIX = CONFIG["manager"]["factory_asset_suffix"]
MIN_STACK = 48 * 1024


def run(*args: str, **env: str) -> None:
    subprocess.run(args, cwd=ROOT, check=True, env={**os.environ, **env})


def cargo(package: str, target: str, features: str, *extra: str, **env: str) -> Path:
    run(
        "cargo", "+esp", "-Zbuild-std=core,alloc", "-Zbuild-std-features=optimize_for_size",
        "build", "-p", package, "--manifest-path", str(ROOT / "Cargo.toml"),
        "--target", target, "--release", "--features", features, *extra, **env,
    )
    return ROOT / "target" / target / "release" / package


def sign(chip: str, elf: Path, signed: Path, limit: int) -> None:
    unsigned = signed.with_name(signed.stem + "-unsigned.bin")
    run("espflash", "save-image", "--chip", chip, "--flash-size", f"{FLASH_SIZE_MB}mb", "--flash-mode", "dio", str(elf), str(unsigned))
    run("espsecure.py", "sign_data", "--version", "2", "--keyfile", str(KEY), "--output", str(signed), str(unsigned))
    run("espsecure.py", "verify_signature", "--version", "2", "--keyfile", str(KEY), str(signed))
    unsigned.unlink()
    size = signed.stat().st_size
    if size > limit:
        raise SystemExit(f"{signed.name} is {size // 1024} KiB, its slot {limit // 1024} KiB")
    print(f"{signed.name}: {size // 1024} of {limit // 1024} KiB")


def pack(image: bytes) -> bytes:
    """Leaves out long runs of one byte; `Packed` in slots/src/lib.rs reads it."""
    out, at = struct.pack("<I", len(image)), 0
    for run_of in re.finditer(rb"(.)\1{31,}", image, re.S):
        if run_of.start() > at:
            out += struct.pack("<I", run_of.start() - at) + image[at:run_of.start()]
        out += struct.pack("<I", len(run_of[0]) | 1 << 31) + run_of[1]
        at = run_of.end()
    if at < len(image):
        out += struct.pack("<I", len(image) - at) + image[at:]
    return out


def main() -> None:
    if not KEY.is_file():
        raise SystemExit("firmware signing key is missing")
    OUT.mkdir(exist_ok=True)
    for entry in TARGETS:
        chip, target, features = entry["chip"], entry["target"], entry["features"]
        # The firmware carries the signed recovery and puts it in its place.
        recovery = ROOT / "target" / f"{chip}-recovery.bin"
        # What the slots of slots/src/lib.rs hold stays as it is for good, so
        # texts that only a debugger shows are left out.
        extra = ["--config", f"target.{target}.rustflags=['-Zfmt-debug=none','-Zlocation-detail=none','-Cllvm-args=-inline-threshold=0']"]
        elf = cargo("espcrypt-recovery", target, features.split(",")[0], *extra)
        sign(chip, elf, recovery, RECOVERY_SIZE)
        if chip in ("esp32", "esp32c6"):
            extra += ["--config", "profile.release.package.sha2.opt-level=3"]
        # The tasks of the radio take turns this often. With the usual 100 every
        # question over Wi-Fi waits some 20 ms for its turn.
        radio = {"ESP_WIFI_CONFIG_TICK_RATE_HZ": "500"} if chip == "esp32" else {}
        packed = recovery.with_suffix(".pack")
        packed.write_bytes(pack(recovery.read_bytes()))
        elf = cargo("espcrypt", target, features, *extra, ESPCRYPT_RECOVERY=str(packed), **radio)
        symbols = {}
        for line in subprocess.run(["nm", str(elf)], capture_output=True, text=True, check=True).stdout.splitlines():
            fields = line.split()
            if len(fields) == 3 and fields[2] in ("_stack_start", "_stack_end"):
                symbols[fields[2]] = int(fields[0], 16)
        stack = symbols.get("_stack_start", 0) - symbols.get("_stack_end", 0)
        if stack < MIN_STACK:
            raise SystemExit(f"{chip} {entry['asset']} leaves only {stack // 1024} KiB stack, need {MIN_STACK // 1024} KiB")
        print(f"{chip} {entry['asset']}: {stack // 1024} KiB stack")
        asset = entry["asset"]
        signed = OUT / f"{chip}-{asset}-{OTA_SUFFIX}.bin"
        sign(chip, elf, signed, entry.get("app_size", APP_SIZE))

        prefix_path = OUT / f"{chip}-prefix.bin"
        if not prefix_path.is_file():
            raise SystemExit(f"custom Rust bootloader build did not produce {prefix_path.name}")
        prefix = prefix_path.read_bytes()
        if len(prefix) != APP_OFFSET:
            raise SystemExit(f"custom bootloader image {prefix_path.name} has an invalid size")
        factory = prefix + signed.read_bytes()
        if len(factory) > FLASH_SIZE_MB * 1024 * 1024:
            raise SystemExit(f"{chip}-{asset} factory image exceeds {FLASH_SIZE_MB} MiB flash")
        (OUT / f"{chip}-{asset}-{FACTORY_SUFFIX}.bin").write_bytes(factory)
    for chip in {entry["chip"] for entry in TARGETS}:
        (OUT / f"{chip}-prefix.bin").unlink()


if __name__ == "__main__":
    main()
