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


def run(*args: str) -> None:
    subprocess.run(args, cwd=ROOT, check=True)


def main() -> None:
    if not KEY.is_file():
        raise SystemExit("firmware signing key is missing")
    OUT.mkdir(exist_ok=True)
    for entry in TARGETS:
        chip, target, features, variant = entry["chip"], entry["target"], entry["features"], entry["firmware"]
        toolchain = "stable" if target.startswith("riscv32") else "esp"
        if toolchain == "stable":
            run("rustup", "target", "add", target, "--toolchain", "stable")
        build = ["cargo", f"+{toolchain}"]
        if toolchain == "esp":
            build.append("-Zbuild-std=core,alloc")
        run(
            *build, "build", "-p", "espcrypt-firmware", "--manifest-path", str(ROOT / "Cargo.toml"),
            "--target", target, "--release", "--features", features,
        )
        elf = ROOT / "target" / target / "release" / "espcrypt-firmware"
        unsigned = OUT / f"{chip}-{variant}-unsigned.bin"
        signed = OUT / f"{chip}-{variant}-{OTA_SUFFIX}.bin"
        run("espflash", "save-image", "--chip", chip, "--flash-size", f"{FLASH_SIZE_MB}mb", "--flash-mode", "dio", str(elf), str(unsigned))
        run("espsecure.py", "sign_data", "--version", "2", "--keyfile", str(KEY), "--output", str(signed), str(unsigned))
        run("espsecure.py", "verify_signature", "--version", "2", "--keyfile", str(KEY), str(signed))
        if signed.stat().st_size > APP_SIZE:
            raise SystemExit(f"{signed.name} exceeds the 1 MiB OTA slot")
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
        (OUT / f"{chip}-{variant}-{FACTORY_SUFFIX}.bin").write_bytes(factory)
    for chip in {entry["chip"] for entry in TARGETS}:
        (OUT / f"{chip}-prefix.bin").unlink()


if __name__ == "__main__":
    main()
