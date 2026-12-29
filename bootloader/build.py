from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent
BUILD = ROOT / "build"
OUT = ROOT.parent / "out"
TARGETS = ("esp32", "esp32c3", "esp32c6", "esp32s3")
# Where the chip looks for its bootloader, when that is not at the start.
BOOTLOADER_OFFSETS = {"esp32": 0x1000}
# Chips that also get a bootloader with secure boot v2. It is a separate
# release file, never part of a factory image: on its first start it burns
# the signing key's digest into eFuses and turns secure boot on for good.
SECURE_TARGETS = ("esp32c3", "esp32s3")
APP_OFFSET = tomllib.loads((ROOT.parent / "config" / "firmware.toml").read_text())["layout"]["app_offset"]
PARTITION_OFFSET = 0x8000


def idf_command() -> list[str]:
    idf_py = Path(os.environ.get("IDF_PATH", "")) / "tools" / "idf.py"
    if os.environ.get("IDF_PATH") and idf_py.is_file():
        return [sys.executable, str(idf_py)]
    return ["idf.py"]


def run(target: str, *args: str, secure: bool = False) -> None:
    name = f"{target}-secure" if secure else target
    sdkconfig = BUILD / f"sdkconfig.{name}"
    env = os.environ.copy()
    env["SDKCONFIG"] = str(sdkconfig)
    defaults = [str(ROOT / "sdkconfig.defaults")]
    if secure:
        defaults.append(str(ROOT / "sdkconfig.secure"))
    env["SDKCONFIG_DEFAULTS"] = ";".join(defaults)
    subprocess.run(
        [*idf_command(), "-B", str(BUILD / name), f"-DSDKCONFIG={sdkconfig}", *args],
        cwd=ROOT,
        env=env,
        check=True,
    )


def main() -> None:
    key = ROOT.parent / "keys" / "firmware-signing-key.pem"
    if not key.is_file():
        raise SystemExit("firmware signing key is missing")
    if idf_command() == ["idf.py"] and shutil.which("idf.py") is None:
        raise SystemExit("idf.py was not found; activate an ESP-IDF 5.x environment first")
    OUT.mkdir(exist_ok=True)
    for target in TARGETS:
        build = BUILD / target
        run(target, "set-target", target)
        run(target, "bootloader", "partition_table")
        prefix = bytearray(b"\xff" * APP_OFFSET)
        bootloader = (build / "bootloader" / "bootloader.bin").read_bytes()
        partition_table = (build / "partition_table" / "partition-table.bin").read_bytes()
        start = BOOTLOADER_OFFSETS.get(target, 0)
        if start + len(bootloader) > PARTITION_OFFSET:
            raise SystemExit(f"{target} bootloader exceeds the partition table boundary")
        if PARTITION_OFFSET + len(partition_table) > APP_OFFSET:
            raise SystemExit(f"{target} partition table overlaps the application slot")
        prefix[start:start + len(bootloader)] = bootloader
        prefix[PARTITION_OFFSET:PARTITION_OFFSET + len(partition_table)] = partition_table
        (OUT / f"{target}-prefix.bin").write_bytes(prefix)
    for target in SECURE_TARGETS:
        build = BUILD / f"{target}-secure"
        run(target, "set-target", target, secure=True)
        run(target, "bootloader", secure=True)
        config = (BUILD / f"sdkconfig.{target}-secure").read_text()
        for line in ("CONFIG_SECURE_BOOT=y", "CONFIG_SECURE_BOOT_V2_ENABLED=y",
                     "CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME=y", "CONFIG_SECURE_ENABLE_SECURE_ROM_DL_MODE=y"):
            if line not in config.splitlines():
                raise SystemExit(f"{target} secure bootloader config lacks {line}")
        # Secure boot v2 with RSA needs revision 0.3 of the ESP32-C3; the
        # firmware refuses older chips before it writes this bootloader.
        if target == "esp32c3" and "CONFIG_ESP32C3_REV_MIN_FULL=3" not in config.splitlines():
            raise SystemExit("esp32c3 secure bootloader must be for chip revision 0.3 and up")
        for line in ("CONFIG_SECURE_BOOT_ALLOW_JTAG=y", "CONFIG_SECURE_BOOT_V2_ALLOW_EFUSE_RD_DIS=y",
                     "CONFIG_SECURE_FLASH_ENC_ENABLED=y", "CONFIG_SECURE_DISABLE_ROM_DL_MODE=y",
                     "CONFIG_SECURE_BOOT_ENABLE_AGGRESSIVE_KEY_REVOKE=y"):
            if line in config.splitlines():
                raise SystemExit(f"{target} secure bootloader config must not have {line}")
        bootloader = build / "bootloader" / "bootloader.bin"
        if bootloader.stat().st_size > PARTITION_OFFSET:
            raise SystemExit(f"{target} secure bootloader exceeds the partition table boundary")
        subprocess.run(["espsecure.py", "verify_signature", "--version", "2", "--keyfile", str(key), str(bootloader)],
                       check=True)
        shutil.copyfile(bootloader, OUT / f"{target}-secure-bootloader.bin")


if __name__ == "__main__":
    main()
