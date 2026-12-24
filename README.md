# KeePassWM for Android

KeePassWM is a password manager for Android. It opens an encrypted [KeePass](https://keepass.info) database file (`.kdbx`) and fills your logins into apps and websites.

It is an **unofficial fork of [Keepass2Android](https://github.com/PhilippC/keepass2android)** by Philipp Crocoll, and is not made or endorsed by its developers. Opening, saving and syncing databases, autofill and the keyboard come from Keepass2Android. KeePassWM adds its own screens, inspired by 1Password, in the same style as the [KeePassWM desktop app](https://github.com/wmdanor/keepasswm-desktop).

## How it differs from Keepass2Android

- **Three tabs.** *Items* lists your entries with quick filters, *Browse* holds templates, folders, tags and the recycle bin, and *Tools* has the password generator and the password health check.
- **Templates shared with the desktop app.** Credit card, bank account, secure note, Wi-Fi network, identity and SSH key are built in. You can edit them and add your own.
- **New entry view and editor**, with live one-time codes, passkeys, attachments, history and custom fields in your own order.
- **Light and dark theme**, and a two-pane layout on tablets.
- **In-app updates** from this repository. The app checks that an update is signed with the same key as the installed version.
- **No Google Play, billing or donation reminders.**
- **The classic screens are still there.** Switch with **Settings → Display → Interface style**.

## Install

Open the [latest release](https://github.com/wmdanor/keepasswm-android/releases/latest) on your phone, download one of the two files and tap it. Both need a 64-bit ARM device, which includes nearly every current phone.

| File | For |
| :--- | :--- |
| `keepasswm-*-arm64.apk` | Most people. Can open and sync databases over the network and update itself. |
| `keepasswm-offline-*-arm64.apk` | People who want an app without internet permission. It opens files on the device only and has no in-app updates or QR code scanner. |

KeePassWM is installed next to Keepass2Android and does not touch it.

Then choose KeePassWM for autofill in Android's settings. If Android 13 or later blocks this with *Restricted setting*, open **Android Settings → Apps → KeePassWM → ⋮ → Allow restricted settings** first. Passkeys need Android 14 or later.

### Update

Open **Tools → App Updates & Previews** and install the newest stable version. For the offline edition, download the new file and install it over the old one. Previews are test builds of open pull requests.

### Moving from KP2A Modern

KeePassWM was called KP2A Modern until version `1.17-modern.<N>`. Android treats it as a new app, so [set it up once more](MODERN_UI.md#moving-from-kp2a-modern) before you remove the old one.

## The KeePassWM apps

| App | What it does |
| :--- | :--- |
| **KeePassWM for Android** (this repository) | Opens your database on the phone, with autofill. |
| [KeePassWM for Linux](https://github.com/wmdanor/keepasswm-desktop) | Manages the same database on the computer. A fork of KeePassXC. |
| [KeePassWM for Firefox](https://github.com/wmdanor/keepasswm-extension) | Fills logins in Firefox on the computer. It gets them from the desktop app. |

The phone and the computer share the database file, not an account. Put the file somewhere both can reach, such as your own server or a synced folder. Templates, favorites, custom field order, one-time codes and passkeys work in both apps.

**Sync over SFTP.** An interrupted upload leaves the old file on the server as it was. If another device saved in the meantime, KeePassWM merges both versions before it uploads. If another device still replaces your last change without having seen it, the next sync puts it back. After you change the master password on another device, unlock with the new one. KeePassWM may ask for the old one once, to add changes that were only on this device. If the key file or hardware key was changed and you can't unlock with the new one, unlock with the old one, set the same new master key in the app, and sync again.

Keep older versions of the database on the server, for example with file system snapshots or a regular backup. Syncing merges changes from both sides, so it also copies a wrong edit or deletion. KeePassWM doesn't set this up for you.

## Build from source

[MODERN_UI.md](MODERN_UI.md#method-3-1-command-local-linux-build--adb-install) lists the requirements, explains the features in detail and shows how to build and install the app with one command. [AGENTS.md](AGENTS.md) describes the code, the tests and the rules for changes. The source code keeps its original names, so that changes from Keepass2Android are easy to merge.

## Problems and security reports

Report problems with KeePassWM in [this repository](https://github.com/wmdanor/keepasswm-android/issues), not to Keepass2Android. Report a vulnerability privately to the maintainer of this repository.

## Credits and license

KeePassWM is built on [Keepass2Android](https://github.com/PhilippC/keepass2android) by Philipp Crocoll and its contributors, which in turn uses the KeePass library by Dominik Reichl. If you find it useful, consider [supporting Keepass2Android](https://philipp.crocoll.net/donate.php). Its original README is in [docs/README.md](docs/README.md).

The code is licensed under the [GNU General Public License v3](license.md).
