#!/usr/bin/env python3
from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "out"
KEY = ROOT / "keys" / "firmware-signing-key.pem"

TARGETS = (
    ("esp32c3", "riscv32imc-unknown-none-elf", "chip-c3", "vault"),
    ("esp32c6", "riscv32imac-unknown-none-elf", "chip-c6", "vault"),
    ("esp32s3", "xtensa-esp32s3-none-elf", "chip-s3", "vault"),
    ("esp32s3", "xtensa-esp32s3-none-elf", "chip-s3,passkey-only", "passkey"),
    ("esp32s3", "xtensa-esp32s3-none-elf", "chip-s3,passkey-store", "vaultkey"),
)
APP_OFFSET = 0x40000
APP_SIZE = 0x100000


def run(*args: str) -> None:
    subprocess.run(args, cwd=ROOT, check=True)


def main() -> None:
    if not KEY.is_file():
        raise SystemExit("firmware signing key is missing")
    OUT.mkdir(exist_ok=True)
    for chip, target, features, variant in TARGETS:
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
        signed = OUT / f"{chip}-{variant}-ota.bin"
        run("espflash", "save-image", "--chip", chip, "--flash-size", "4mb", "--flash-mode", "dio", str(elf), str(unsigned))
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
        if len(factory) > 4 * 1024 * 1024:
            raise SystemExit(f"{chip}-{variant} factory image exceeds 4 MiB flash")
        (OUT / f"{chip}-{variant}-factory.bin").write_bytes(factory)
    for chip in {entry[0] for entry in TARGETS}:
        (OUT / f"{chip}-prefix.bin").unlink()


if __name__ == "__main__":
    main()
