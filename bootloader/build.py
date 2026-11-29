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
TARGETS = ("esp32c3", "esp32c6", "esp32s3")
APP_OFFSET = tomllib.loads((ROOT.parent / "config" / "firmware.toml").read_text())["layout"]["app_offset"]
PARTITION_OFFSET = 0x8000


def idf_command() -> list[str]:
    idf_py = Path(os.environ.get("IDF_PATH", "")) / "tools" / "idf.py"
    if os.environ.get("IDF_PATH") and idf_py.is_file():
        return [sys.executable, str(idf_py)]
    return ["idf.py"]


def run(target: str, *args: str) -> None:
    sdkconfig = BUILD / f"sdkconfig.{target}"
    env = os.environ.copy()
    env["SDKCONFIG"] = str(sdkconfig)
    env["SDKCONFIG_DEFAULTS"] = str(ROOT / "sdkconfig.defaults")
    subprocess.run(
        [*idf_command(), "-B", str(BUILD / target), f"-DSDKCONFIG={sdkconfig}", *args],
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
        if len(bootloader) > PARTITION_OFFSET:
            raise SystemExit(f"{target} bootloader exceeds the partition table boundary")
        if PARTITION_OFFSET + len(partition_table) > APP_OFFSET:
            raise SystemExit(f"{target} partition table overlaps the application slot")
        prefix[:len(bootloader)] = bootloader
        prefix[PARTITION_OFFSET:PARTITION_OFFSET + len(partition_table)] = partition_table
        (OUT / f"{target}-prefix.bin").write_bytes(prefix)


if __name__ == "__main__":
    main()
