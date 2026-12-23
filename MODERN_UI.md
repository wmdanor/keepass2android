# KeePassWM for Android (`modern-ui`)

KeePassWM is an independent fork of [Keepass2Android](https://github.com/PhilippC/keepass2android) by Philipp Crocoll. It was called KP2A Modern until version `1.17-modern.<N>`.

A 1Password-inspired Modern Material UI layer for Keepass2Android styled with the **KeePassWM** desktop Light and Dark palette, while maintaining full KDBX format, database template, and feature compatibility with upstream Keepass2Android and [`wmdanor/keepasswm-desktop`](https://github.com/wmdanor/keepasswm-desktop).

---

## Personal-Fork Defaults (No Google Play / Bloat)

This branch is tuned for direct personal installation and fast updates:
- **Side-by-Side Package ID (`ModernSideBySide=true` default):** Builds as `io.github.wmdanor.keepasswm` (**KeePassWM**) or `io.github.wmdanor.keepasswm_nonet` (**KeePassWM Offline**), so it installs cleanly alongside official Play Store Keepass2Android without certificate conflicts.
- **Slim Single-ABI (`android-arm64` default):** Targets `arm64-v8a` only by default for modern Android phones (~3.5x faster builds and smaller APKs). Pass `--all-abis` (`-p:AndroidAllAbis=true`) if you ever need legacy 32-bit or emulator ABIs.
- **Zero Store / Donation Nag (`DonationMode=None` default):** Google Play Billing, donate menus, changelog donation links, and fullscreen birthday/holiday donate reminders are disabled by default.
- **Persistent Personal Signing Key:** Uses `~/.config/kp2a-modern/personal.keystore` locally and encrypted secrets in the `release` environment on GitHub, which only the `modern-ui` branch can use, so every update—from GitHub Releases or local `adb install -r`—upgrades seamlessly in place without resetting Biometrics or QuickUnlock.

---

## Moving from KP2A Modern

Android treats KeePassWM as a new app, so it is installed next to KP2A Modern and starts without its settings.
1. In KP2A Modern, sync your database. If the database exists only inside that app, export it first.
2. Install KeePassWM and open the database again. Set up sync, biometric unlock and QuickUnlock.
3. In Android settings, choose KeePassWM for autofill, passkeys and the keyboard.
4. Uninstall KP2A Modern when everything works. Its in-app updater does not offer KeePassWM.

The database itself does not change, and the source code keeps the upstream names. `src/keepass2android-app/modern/Branding.targets` puts the new name into the inherited texts during the build.

---

## Which APK Should I Install? (`Net` vs `NoNet`)

Each `modern-ui` CI build publishes a permanent versioned release `v1.17-wm.<N>` marked **`Latest`** on GitHub Releases:

1. **`keepasswm-1.17-wm.<N>-arm64.apk` (`Net` flavor — Recommended / Default):**
   - Full-featured **KeePassWM** (`io.github.wmdanor.keepasswm`).
   - Supports local/SAF/Syncthing files, WebDAV/SFTP/Dropbox/Drive/OneDrive sync, and camera TOTP QR code scanning.
2. **`keepasswm-offline-1.17-wm.<N>-arm64.apk` (`NoNet` flavor — Strict Offline):**
   - **KeePassWM Offline** (`io.github.wmdanor.keepasswm_nonet`) with **zero `INTERNET` permission** enforced by Android OS.
   - Local/SAF/Syncthing vaults only; omits cloud sync and the Google Play Services barcode QR scanner.

---

## Installing & Updating on Your Phone

### Method 1: Verified In-App Updates & PR Previews (`Net` Edition)
Once KeePassWM (`io.github.wmdanor.keepasswm`) is installed, you can update to the latest stable release or install active PR preview builds directly inside the app:
1. Open the **Tools** tab -> **App Updates & Previews** -> **Check for Updates & Previews**.
2. Switch between **Stable** (`v1.17-wm.<N>`) and **Previews (PR)** (`pr-<N>`) builds, then tap **Download & Install** / **Install Preview**.
3. Optionally enable **Check for stable updates on launch** (throttled to at most once every 12 hours; checks stable releases only and never auto-installs).
4. **Zero-third-party supply-chain verification:**
   - Hardcoded solely to this repository, `wmdanor/keepasswm-android`, and its old name `wmdanor/keepass2android`, over HTTPS using system CAs only (cleartext and user CAs blocked via `network_security_config.xml`), with strict redirect allowlisting to official GitHub release asset hosts.
   - APKs are built without the signing key. A separate workflow, which always runs from `modern-ui` and never runs pull request code, signs and publishes them, only for builds and pull requests by the repository owner `wmdanor`. A signed preview still contains unmerged code, so install previews only from pull requests you trust.
   - Before launching Android's package installer via a cache-scoped `FileProvider`, the app verifies the APK's SHA-256 digest against GitHub's release digest/checksums, confirms the package ID matches `io.github.wmdanor.keepasswm`, blocks downgrades, and verifies the APK's signing certificate SHA-256 **exactly matches** your installed personal signing key.
   - The strict offline edition (`io.github.wmdanor.keepasswm_nonet`) omits the updater, `INTERNET`, and `REQUEST_INSTALL_PACKAGES` entirely.

### Method 2: 1-Tap Phone Install via GitHub Releases (First Install or Offline Edition)
1. Open [Latest Release](https://github.com/wmdanor/keepasswm-android/releases/latest) (or browse all builds at [Releases](https://github.com/wmdanor/keepasswm-android/releases)) on your phone.
2. Download `keepasswm-1.17-wm.<N>-arm64.apk` (or `keepasswm-offline-1.17-wm.<N>-arm64.apk`).
3. Tap the downloaded APK and choose **Install / Update**.
   - *Checking your installed build:* Look at the footer of the **Tools** tab or **Settings -> About** to see your exact `1.17-wm.<N>+<sha> (build <versionCode>)`.
   - *Android 13+ Autofill note:* If Autofill or Keyboard settings show *"Restricted setting"*, open **Android Settings -> Apps -> KeePassWM -> ⋮ -> Allow restricted settings**, unlock once, then enable Autofill.

### Method 3: 1-Command Local Linux Build & ADB Install
On a Linux workstation with `.NET 9 SDK` (`dotnet workload install android`), `OpenJDK 17`, `Android SDK` (`platforms;android-26`, `platforms;android-35`, `platforms;android-36`, `build-tools;35.0.0`, `ndk;28.2.13676358`), and `adb`:

```bash
# Build signed arm64 Standard APK and install over USB / Wireless ADB:
./scripts/dev/install.sh

# Or build the strict Offline APK:
./scripts/dev/install.sh --offline

# Or build both into dist/ without needing a phone plugged in:
./scripts/dev/install.sh --both --build-only

# Optional: store this workstation's signing key in the release environment on GitHub
# so local builds and GitHub Release builds share one signing certificate:
./scripts/dev/keystore.sh sync-github wmdanor/keepasswm-android
```

---

## Building & Testing Reference

```bash
# Run cross-platform autofill + Modern Core & KDBX round-trip unit tests
./scripts/dev/test.sh

# Default Debug / Release builds (Net, arm64-v8a, ModernSideBySide=true, DonationMode=None)
./scripts/dev/build.sh
./scripts/dev/build.sh Net Release apk

# Build Offline flavor or 4-ABI universal APK explicitly
./scripts/dev/build.sh NoNet Release apk
./scripts/dev/build.sh Net Release apk true None true
```

---

## Key Features & Architecture

### 1. Dual UI Mode + Runtime Switcher
- **Modern UI** (`UiInterfacePreference.ModernValue`, default) and **Classic UI** (`UiInterfacePreference.ClassicValue`) live side-by-side in the same APK.
- Switch anytime without losing vault data via **Settings -> Display -> Interface** (`ui_interface_key`) or directly from toolbar / overflow menus (`Switch to Classic UI` / `Switch to Modern UI`).

### 2. Navigation & Adaptive Screen Scopes
- **Database Switcher (`SelectCurrentDbActivity`)**: Modern vault cards with recent database metadata, open/create actions, and dark/light surface styling.
- **Master Unlock (`PasswordActivity`) & QuickUnlock (`QuickUnlock`)**: Clean card-framed unlock forms preserving every Classic keyfile, YubiKey, Biometric, and QuickUnlock capability with keyboard learning disabled (`flagNoPersonalizedLearning`).
- **Vault Home (`ModernVaultActivity`)**:
  - **Phones (`modern_vault.xml`)**: Pinned top vault switcher pill + sync/lock/overflow bar, live search bar with syntax help (`?`), and unified 3-tab `BottomNavigationView`:
    - **Items**: Flat vault entry feed with a visible horizontal **Quick Filter Chip bar** (`All`, `Favorites`, `Logins`, `2FA`, `Passkeys`, and active vault templates). **Double-tapping `Items`** focuses search and opens the soft keyboard; single re-tap scrolls to top.
    - **Browse**: Self-contained organization directory combining **Item Types & Templates** (`Favorites`, `Logins`, `2FA`, `Passkeys`, Templates, `Manage Templates…`), **Folders** (excluding internal `EntryTemplatesGroup` and `RecycleBin`), **Tags**, and **Watchtower & Trash** (`Weak`, `Reused`, `Expired`, `Expiring Within 30 Days`, `Recycle Bin`). All drill-downs stay inside **Browse**, **re-tapping `Browse`** immediately pops back to Browse root, and context-aware `+` adapts to the active folder or template.
    - **Tools**: Live Random & Diceware Passphrase generator (`PassphraseGeneratorEngine` + `Wordlist.DefaultWords`), clickable Vault Password Health metrics (`PasswordHealthEvaluator` drilling cleanly into Browse), and Template / Settings shortcuts.
  - **Tablets / Foldables (`layout-sw600dp/modern_vault.xml`)**: `NavigationRailView` + `380dp` master list pane + live right-hand detail pane driven by shared `ModernEntryDetailRenderer`.
  - See [docs/CROSS_PLATFORM_UX_DECISIONS.md](docs/CROSS_PLATFORM_UX_DECISIONS.md) for the shared Android ↔ desktop (`wmdanor/keepasswm-desktop`) navigation and KDBX UX specification.
- **Entry Detail (`ModernEntryActivity` + `ModernEntryDetailRenderer`)**:
  - Card-grouped Header, Quick Actions (`Copy Username`, `Copy Password`, `Copy 2FA`, `Open URL`), Live TOTP card with 1-second countdown + `QRCoder` setup QR modal, Passkey (`KPEX_PASSKEY_*`) card, template/ordered custom fields card, Additional URLs (`KP2A_URL_*`), plain-text Notes card, Attachments (image preview + SAF `ActionCreateDocument` export), and Entry History snapshots (`Restore Version` / `Delete Snapshot`).
- **Entry Editor (`ModernEntryEditActivity`)**:
  - Icon picker, folder picker, draft-preserving template switcher, expandable **Inline Password & Passphrase Generator**, inline **2FA / TOTP** drawer (Base32 / `otpauth://totp/` URI parser, SHA1/SHA256/SHA512/Steam options, and QR scan in `Net` flavor via `#if !NO_QR_SCANNER`), reorderable Custom Fields (`KeePassXC.CustomFieldOrder`), Additional URLs, Tags, Override URL, Expiry picker, and Attachments.
  - Full `AppTask` compatibility (`SearchUrlTask`, `AttachFileToEntryTask`, `SelectEntryTask`, `CreateEntryThenCloseTask`, `MoveElementsTask`) via `IEntryActivityHost`.
- **Template Manager & Editor (`ModernTemplateManagerActivity` / `ModernTemplateEditorActivity`)**:
  - Unified view of vault templates and KeePassXC's 5 built-in templates (`Credit Card` icon `66`, `Bank Account` icon `37`, `Secure Note` icon `44`, `Wi-Fi Network` icon `1`, `Identity` icon `9`).
  - **Save Entry as Template…** extracts custom/template schemas and `KeePassXC.CustomFieldOrder` while stripping live passwords, protected values, TOTP secrets, passkey keys, and personal notes.

### 3. KeePassXC & Legacy KP2A Compatibility
- **Lazy Built-In Materialization**: KeePassXC's 5 built-in templates are presented virtually with zero database-open nag dialogs; selecting one only materializes an `_etm_template=1` entry into the database's `EntryTemplatesGroup` (`Templates`) when the user saves a new entry or explicitly customizes the template.
- **Custom Field Ordering**: Reads and persists `KeePassXC.CustomFieldOrder` JSON arrays in `PwEntry.CustomData`.
- **Legacy KP2A Templates & GUID Links**: Supports both 32-character uppercase hex and braced/hyphenated GUIDs in `_etm_template_uuid`, plus KP2A special template keys (`@exp_date`, `@tags`, `@override`, `@confirm`, `KP2A_TemplateId`).

### 4. KeePassWM Palette & Security Hygiene
- **Light (`values/colors_modern.xml`) & Dark (`values-night/colors_modern.xml`)**: Neutral surfaces (`#F4F5F7` / `#FFFFFF` light, `#18191C` / `#23252A` dark) paired with KeePass green accents (`#4C7D1E` light, `#6EC052` dark) and optional Material You dynamic color override (`use_dynamic_colors_key`).
- **Change Master Key (`ModernChangeMasterKeyActivity` + `MasterKeyChangePlan`)**: Password, key file (system file picker) and hardware key (KeePassXC compatible challenge-response through ykDroid) are changed one by one. Parts which are not touched are kept.
- **Security**: All Modern activities inherit `LockCloseActivity` (`FLAG_SECURE` + lock timeout enforcement), apply `SetNoPersonalizedLearning` / `flagNoPersonalizedLearning`, copy via `CopyToClipboardService.CopyValueToClipboardWithTimeout`, scrub revealed secrets, TOTP timers, and QR modals in `ScrubSensitiveState()` on `OnPause`/`OnDestroy`/Lock, and render notes strictly as plain text.
