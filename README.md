# espcrypt firmware

The firmware that runs on your ESP Crypt board. You do not need to download
anything from here: the [ESP Crypt app](https://github.com/espcrypt/manager)
installs and updates it for you.

## Supported boards

| Firmware | Features | Boards |
| --- | --- | --- |
| `espcrypt` | Vault, passkeys, SSH keys and security features | ESP32-S3 |
| `espcrypt lite` | Vault only | ESP32-C3 and ESP32-C6 |

## LED

| LED | Meaning |
| --- | --- |
| Red, double pulse | Locked |
| Green, solid | Unlocked |
| Purple, breathing | No passphrase set yet |
| Orange, double pulse | Unlocking |
| Green, double pulse | Syncing with the backup board |
| Yellow, double pulse | Updating |
| White blinking | Press BOOT to confirm |
| Red, three times | Wrong passphrase |

RGB LEDs fade smoothly. Single-color LEDs use the same timing as on/off pulses.

## License

GNU Lesser General Public License v3.0 or later. See [LICENSE](LICENSE).
