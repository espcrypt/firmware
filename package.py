#!/usr/bin/env python3
from __future__ import annotations

import hashlib
import lzma
import os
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
PARTITION_OFFSET = 0x8000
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


def packed(image: bytes, window: int) -> bytes:
    """What slots/src/unpack.rs can unpack."""
    how = {"id": lzma.FILTER_LZMA1, "dict_size": window, "lc": 0, "lp": 0, "pb": 0, "nice_len": 273, "depth": 1000}
    return lzma.compress(image, format=lzma.FORMAT_RAW, filters=[how])


def pack(image: bytes) -> bytes:
    """Its length, its hash and the image itself; `Packed` in slots/src/lib.rs reads it."""
    return struct.pack("<I", len(image)) + hashlib.sha256(image).digest() + packed(image, 4096)


def pack_update(image: bytes) -> bytes:
    """For a board that gets its updates itself; `PACKED` in device/src/firmware.rs tells what the head is."""
    body = packed(image, 8192)
    body += bytes(-(256 + len(body)) % 4096)
    head = b"espcrypt:packed!" + struct.pack("<I12x", len(image)) + hashlib.sha256(body).digest() + image[:112]
    return head.ljust(256, b"\0") + body


def widen(prefix: bytes, size: int) -> bytes:
    """Puts the entries in the table that `widen` in slots/src/wide.rs writes on a board."""
    def entry(kind: int, at: int, length: int, name: bytes) -> bytes:
        return struct.pack("<4sII16sI", bytes([0xaa, 0x50, 0, kind]), at, length, name, 0)
    at = PARTITION_OFFSET + 6 * 32
    if prefix[at - 32:at - 30] != b"\xeb\xeb" or prefix[at:at + 128] != b"\xff" * 128:
        raise SystemExit("the partition table is not the one that the layout goes on from")
    recovery = entry(0x11, APP_OFFSET + size, RECOVERY_SIZE, b"ota_1")
    new = entry(0x10, APP_OFFSET, size, b"ota_0") + 2 * recovery
    return prefix[:at] + new + prefix[at + len(new):]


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
        # question over Wi-Fi waits some 20 ms for its turn. And a computer may
        # send two packets before it hears back, for which wifi.rs has the room.
        radio = {"ESP_WIFI_CONFIG_TICK_RATE_HZ": "500", "ESP_WIFI_CONFIG_MAX_BURST_SIZE": "2"} if chip == "esp32" else {}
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
        size = entry.get("app_size", APP_SIZE)
        sign(chip, elf, signed, size)

        if chip == "esp32":
            signed.with_suffix(".pak").write_bytes(pack_update(signed.read_bytes()))

        prefix_path = OUT / f"{chip}-prefix.bin"
        if not prefix_path.is_file():
            raise SystemExit(f"custom Rust bootloader build did not produce {prefix_path.name}")
        prefix = prefix_path.read_bytes()
        if len(prefix) != APP_OFFSET:
            raise SystemExit(f"custom bootloader image {prefix_path.name} has an invalid size")
        if size != APP_SIZE:
            prefix = widen(prefix, size)
        factory = prefix + signed.read_bytes()
        if len(factory) > FLASH_SIZE_MB * 1024 * 1024:
            raise SystemExit(f"{chip}-{asset} factory image exceeds {FLASH_SIZE_MB} MiB flash")
        (OUT / f"{chip}-{asset}-{FACTORY_SUFFIX}.bin").write_bytes(factory)
    for chip in {entry["chip"] for entry in TARGETS}:
        (OUT / f"{chip}-prefix.bin").unlink()


if __name__ == "__main__":
    main()
