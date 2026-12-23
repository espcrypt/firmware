# espcrypt firmware

The firmware that runs on your espcrypt board. You do not need to download
anything from here: the [espcrypt app](https://github.com/espcrypt/manager)
installs and updates it for you.

## Supported boards

| Firmware | Features | Boards |
| --- | --- | --- |
| `espcrypt` | Vault, passkeys, SSH keys and security features | ESP32-S3 |
| `espcrypt lite` | Vault and SSH keys | ESP32-C3 and ESP32-C6 |

## Updates and storage

The app updates a board over USB, only with firmware signed by espcrypt, and
everything on the board stays. While an update runs, a small recovery takes
over; when the update breaks off, the board waits there until the app puts the
firmware back. From version 0.1.70 this recovery replaces the second copy of the
firmware, which leaves 2.4 MB for your data instead of 0.4. Older boards change
over by themselves at that update.

| Folder | What it is |
| --- | --- |
| `device` | The firmware |
| `recovery` | The recovery that writes the firmware |
| `slots` | Where everything is in flash, and the signature check |
| `protocol`, `vault-core` | The commands of the app, and the encrypted storage |
| `bootloader`, `config`, `vendor` | Bootloader, settings, and libraries with changes |

## LED

| LED | Meaning |
| --- | --- |
| Red, pulsing | Locked |
| Green, pulsing | Unlocked |
| Orange, pulsing | No passphrase set yet |
| Yellow, fast blinking | Busy (unlocking, changing the passphrase, making a key) |
| Purple, fast blinking | Backup or sync |
| Light blue, fast blinking | Firmware update |
| Blue, pulsing | Locked, reachable over Wi-Fi only |
| White, blinking | Press BOOT to confirm (`espcrypt` and `espcrypt lite`) |
| White, fast blinking | Now hold BOOT for two seconds |
| Red, three times | Wrong passphrase |

RGB LEDs fade smoothly. Single-color LEDs use the same timing as on/off pulses.
Only the ESP32-S3 uses its LED. On the ESP32-C3 and ESP32-C6 it is always off.

## License

GNU Lesser General Public License v3.0 or later. See [LICENSE](LICENSE).
