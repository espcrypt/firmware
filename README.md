# espcrypt firmware

The firmware that runs on your espcrypt board. You do not need to download
anything from here: the [espcrypt app](https://github.com/espcrypt/manager)
installs and updates it for you.

## Supported boards

| Firmware | Features | Boards |
| --- | --- | --- |
| `espcrypt` | Vault, passkeys, SSH keys and security features | ESP32-S3 |
| `espcrypt lite` | Vault and SSH keys | ESP32-C3 and ESP32-C6 |

## LED

| LED | Meaning |
| --- | --- |
| Red, pulsing | Locked |
| Green, pulsing | Unlocked |
| Orange, pulsing | No passphrase set yet |
| Red, fast blinking | Busy (unlocking, PIN change, backup sync) |
| Orange, fast blinking | Firmware update |
| White blinking | Press BOOT to confirm (`espcrypt` and `espcrypt lite`) |
| Red, three times | Wrong passphrase |

RGB LEDs fade smoothly. Single-color LEDs use the same timing as on/off pulses.
On the ESP32-C3 the LED is off until you turn it on in the app; it always blinks while it waits for BOOT.

## License

GNU Lesser General Public License v3.0 or later. See [LICENSE](LICENSE).
