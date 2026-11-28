PYTHON ?= python3
IDF_PATH ?=
PORT ?=
CHIP ?= esp32s3
VARIANT ?= vault
IMAGE ?= out/$(CHIP)-$(VARIANT)-factory.bin

.PHONY: help build bootloader firmware package clean ports flash

help:
	@printf '%s\n' 'make build       Build bootloader and all signed firmware variants' 'make bootloader  Build custom bootloader images' 'make firmware    Build and package all firmware variants' 'make clean       Remove generated build files' 'make ports       List connected ESP serial ports' 'make flash       Flash IMAGE to address 0 (set PORT=... CHIP=... VARIANT=...)'

build: bootloader firmware

bootloader:
	@test -n "$(IDF_PATH)" || (echo 'Set IDF_PATH to your ESP-IDF installation' >&2; exit 1)
	. "$(IDF_PATH)/export.sh" >/dev/null && $(PYTHON) bootloader/build.py

firmware:
	@test -n "$(IDF_PATH)" || (echo 'Set IDF_PATH to your ESP-IDF installation' >&2; exit 1)
	. "$(IDF_PATH)/export.sh" >/dev/null && rustup component add rust-src --toolchain esp && $(PYTHON) package.py

package: firmware

clean:
	rm -rf target out bootloader/build

ports:
	espflash list-ports

flash:
	@test -n "$(PORT)" || (echo 'Set PORT, for example PORT=/dev/ttyACM0' >&2; exit 1)
	@test -f "$(IMAGE)" || (echo 'Firmware image not found: $(IMAGE)' >&2; exit 1)
	espflash write-bin --port "$(PORT)" 0x0 "$(IMAGE)"
