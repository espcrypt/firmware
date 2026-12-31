# espcrypt firmware

The firmware that runs on your espcrypt board. You do not need to download
anything from here: the [espcrypt app](https://github.com/espcrypt/manager)
installs and updates it for you.

## Supported boards

| Firmware | Features | Boards |
| --- | --- | --- |
| `espcrypt` | Vault, passkeys, SSH keys and security features | ESP32-S3 |
| `espcrypt lite` | Vault and SSH keys | ESP32-C3 and ESP32-C6 |
| `espcrypt CYD` | Vault, passkeys and SSH keys, all on a touch screen | Freenove FNK0114B: ESP32 with a 2.8 inch screen |

## Updates and storage

The app updates a board over USB, only with firmware signed by espcrypt, and
everything on the board stays. `espcrypt CYD` also takes an update over Wi-Fi or
Bluetooth, after a yes on its screen: it first keeps and checks all of it. It can
also look for the newest version itself, under Settings, and install that without
a computer. While an update runs, a small recovery takes over; when the update
breaks off, the board waits there until the app puts the firmware back. From version 0.1.70 this recovery replaces the second copy of the
firmware, which leaves 2.4 MB for your data instead of 0.4. Older boards change
over by themselves at that update. `espcrypt CYD` leaves 1 MB for your data and the
rest for its firmware. A board with a version before 0.1.93 first gets that one,
which makes the room, and then the newest.

| Folder | What it is |
| --- | --- |
| `device` | The firmware |
| `recovery` | The recovery that writes the firmware |
| `slots` | Where everything is in flash, and the signature check |
| `touch` | The pages of `espcrypt CYD` |
| `protocol`, `vault-core` | The commands of the app, and the encrypted storage |
| `bootloader`, `config`, `vendor` | Bootloader, settings, and libraries with changes |

## The board with a touch screen

`espcrypt CYD` needs no computer: everything in the vault can be made, seen and
removed on its screen, and it needs no button. The passphrase is a PIN of 4 to 64
digits, letters and signs there, because it is typed on the screen. A computer that wants to
sign in, sign, fill in a password or open a vault gets its answer on the screen:
yes or no. It can also ask the app on a paired computer to open, close or make a
vault, over the cable, Wi-Fi or Bluetooth.

The screen wakes with a touch. In the settings the BOOT button can take that
over, for a case where it can be reached: one press turns the screen off and
locks the vault, the next one turns the screen on again.

A memory card (FAT32) can hold encrypted backups and single items, and the board
can copy, move, rename and delete what is on the card, or format it. The files
open with the PIN the board had when it made them, so a short PIN also makes a
weak backup. It works on its USB port with or without a battery; with a battery
it turns itself off after a while without the cable, and a touch turns it on
again.

The ESP32 is an older chip than the ESP32-S3. This firmware does not use its
secure boot or flash encryption, and the board is no security key over USB: its
passkeys go through the browser extension of the app.

## Wireless

A board can also be used without a cable: over Wi-Fi or over Bluetooth, one of
the two, or neither. Bluetooth is slower and does not reach as far, but the
board stays cooler and uses less power. Everything that goes over Wi-Fi goes
over Bluetooth too, in the same encrypted session: only a computer that was
paired over USB gets in.

## Reset

`Reset this espvault` in the app erases everything on a board, for its next
owner or when the passphrase is lost: keys, passwords, passkeys, Wi-Fi and the
passphrase itself. It goes over USB, and asks to press BOOT and then hold it for
five seconds. The firmware stays, so it also works with secure boot on. Secure
boot and the chip key are burned into the chip and cannot be turned off again,
by anybody; a board with both is as good as new for its next owner.

### Wipe code

A second passphrase, if you want one, that has the board erase itself. Who
types it to unlock the board is told that the passphrase is wrong; the board
restarts, writes over everything it kept and erases that. Nothing brings it
back but a backup. Set it on the screen (Settings, Wipe code), in the app
(Passphrase & safety) or with `espcrypt wipe-code on`.

Your own passphrase is always tried first, and any other one only asks again.
A code that is nearly your passphrase, one typing mistake away, is refused.
Only what somebody types for this board erases it: a passphrase that an app
kept never does. The memory card is not erased.

## LED

| LED | Meaning |
| --- | --- |
| Red, pulsing | Locked |
| Green, pulsing | Unlocked |
| Orange, pulsing | No passphrase set yet |
| Yellow, fast blinking | Busy (unlocking, changing the passphrase, making a key) |
| Purple, fast blinking | Backup or sync |
| Light blue, fast blinking | Firmware update |
| Blue and green in turn, faint, breathing | On a charger, reachable over Wi-Fi |
| Blue and white in turn, faint, breathing | On a charger, reachable over Bluetooth |
| Orange, faint, steady | On a charger, wireless is off |
| White, blinking | Press BOOT to confirm (`espcrypt` and `espcrypt lite`) |
| White, fast blinking | Now hold BOOT for two seconds, or five for a reset |
| Red, three times | Wrong passphrase |

RGB LEDs fade smoothly. Single-color LEDs use the same timing as on/off pulses,
and on a charger they fade fast on Wi-Fi and slowly on Bluetooth.
Only the ESP32-S3 uses its LED. On the ESP32-C3 and ESP32-C6 it is always off.

On a charger (no computer on the cable) one click on BOOT of an ESP32-S3 changes
its wireless: Wi-Fi, Bluetooth, off, and round again. Wi-Fi is skipped when the
board knows no network. The board restarts with the new choice and is locked
then; it is the same choice as in the app.

## Passkeys
An ESP32-S3 is a security key over USB. With the browser extension of the app
the same passkeys also work over Wi-Fi and Bluetooth, for a paired computer and
only while the board is unlocked. The passphrase then counts as the PIN, and
BOOT is asked for as over USB, unless you turned that off for passkeys.

## License

GNU Lesser General Public License v3.0 or later. See [LICENSE](LICENSE).
