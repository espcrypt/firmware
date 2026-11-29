#!/usr/bin/env python3
from __future__ import annotations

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
FLASH_SIZE_MB = CONFIG["layout"]["flash_size_mb"]
OTA_SUFFIX = CONFIG["manager"]["ota_asset_suffix"]
FACTORY_SUFFIX = CONFIG["manager"]["factory_asset_suffix"]
MIN_STACK = 48 * 1024


def run(*args: str) -> None:
    subprocess.run(args, cwd=ROOT, check=True)


def main() -> None:
    if not KEY.is_file():
        raise SystemExit("firmware signing key is missing")
    OUT.mkdir(exist_ok=True)
    for entry in TARGETS:
        chip, target, features = entry["chip"], entry["target"], entry["features"]
        build = ["cargo", "+esp", "-Zbuild-std=core,alloc"]
        run(
            *build, "build", "-p", "espcrypt", "--manifest-path", str(ROOT / "Cargo.toml"),
            "--target", target, "--release", "--features", features,
        )
        elf = ROOT / "target" / target / "release" / "espcrypt"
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
        unsigned = OUT / f"{chip}-{asset}-unsigned.bin"
        signed = OUT / f"{chip}-{asset}-{OTA_SUFFIX}.bin"
        run("espflash", "save-image", "--chip", chip, "--flash-size", f"{FLASH_SIZE_MB}mb", "--flash-mode", "dio", str(elf), str(unsigned))
        run("espsecure.py", "sign_data", "--version", "2", "--keyfile", str(KEY), "--output", str(signed), str(unsigned))
        run("espsecure.py", "verify_signature", "--version", "2", "--keyfile", str(KEY), str(signed))
        if signed.stat().st_size > APP_SIZE:
            raise SystemExit(f"{signed.name} exceeds the {APP_SIZE // 1024} KiB OTA slot")
        unsigned.unlink()

        prefix_path = OUT / f"{chip}-prefix.bin"
        if not prefix_path.is_file():
            raise SystemExit(f"custom Rust bootloader build did not produce {prefix_path.name}")
        prefix = prefix_path.read_bytes()
        if len(prefix) != APP_OFFSET:
            raise SystemExit(f"custom bootloader image {prefix_path.name} has an invalid size")
        factory = prefix + signed.read_bytes()
        if len(factory) > FLASH_SIZE_MB * 1024 * 1024:
            raise SystemExit(f"{chip}-{variant} factory image exceeds {FLASH_SIZE_MB} MiB flash")
        (OUT / f"{chip}-{asset}-{FACTORY_SUFFIX}.bin").write_bytes(factory)
    for chip in {entry["chip"] for entry in TARGETS}:
        (OUT / f"{chip}-prefix.bin").unlink()


if __name__ == "__main__":
    main()
