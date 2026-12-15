# Keepass2Android Modern UI (`modern-ui`)

A 1Password-inspired Modern Material UI layer for Keepass2Android styled with the **KeePassXC Modern** Light and Dark palette, while maintaining full KDBX format, database template, and feature compatibility with upstream Keepass2Android and [`wmdanor/keepassxc`](https://github.com/wmdanor/keepassxc).

---

## Key Features & Architecture

### 1. Dual UI Mode + Runtime Switcher
- **Modern UI** (`UiInterfacePreference.ModernValue`, default) and **Classic UI** (`UiInterfacePreference.ClassicValue`) live side-by-side in the same APK.
- Switch anytime without restarting data or losing vault compatibility via **Settings -> Display -> Interface** (`ui_interface_key`) or directly from toolbar / overflow menus (`Switch to Classic UI` / `Switch to Modern UI`).

### 2. Navigation & Adaptive Screen Scopes
- **Database Switcher (`SelectCurrentDbActivity`)**: Modern vault cards with recent database metadata, open/create actions, and dark/light surface styling.
- **Master Unlock (`PasswordActivity`) & QuickUnlock (`QuickUnlock`)**: Clean card-framed unlock forms preserving every Classic keyfile, YubiKey, Biometric, and QuickUnlock capability with keyboard learning disabled (`flagNoPersonalizedLearning`).
- **Vault Home (`ModernVaultActivity`)**:
  - **Phones (`modern_vault.xml`)**: Pinned top vault switcher pill + sync/lock/overflow bar, live search bar with syntax help (`?`), and 4-tab `BottomNavigationView`:
    - **Items**: Favorites + active vault entries + inline sort/filter chips
    - **Categories**: Passwords, Logins, TOTP / 2FA, Passkeys, Attachments, Expiring Soon, Weak Passwords, Trash, Tags, and Template categories
    - **Folders**: Hierarchical folder drill-down + breadcrumbs
    - **Tools**: Live Random & Diceware Passphrase generator (`PassphraseGeneratorEngine` + `Wordlist.DefaultWords`), Vault Password Health metrics (`PasswordHealthEvaluator`), and Template Manager / Settings shortcuts
  - **Tablets / Foldables (`layout-sw600dp/modern_vault.xml`)**: `NavigationRailView` + `380dp` master list pane + live right-hand detail pane driven by shared `ModernEntryDetailRenderer`.
- **Entry Detail (`ModernEntryActivity` + `ModernEntryDetailRenderer`)**:
  - Card-grouped Header (template pill, folder pill, tags, expiry banner), Quick Actions (`Copy Username`, `Copy Password`, `Copy 2FA`, `Open URL`), Live TOTP card with 1-second countdown + `QRCoder` setup QR modal, Passkey (`KPEX_PASSKEY_*`) card, template/ordered custom fields card, Additional URLs (`KP2A_URL_*`), plain-text Notes card, Attachments (image preview + SAF `ActionCreateDocument` export), and Entry History snapshots (`Restore Version` / `Delete Snapshot`).
- **Entry Editor (`ModernEntryEditActivity`)**:
  - Icon picker, folder picker, draft-preserving template switcher, expandable **Inline Password & Passphrase Generator**, inline **2FA / TOTP** drawer (Base32 / `otpauth://totp/` URI parser, SHA1/SHA256/SHA512/Steam options, and optional QR scan in `Net` flavor via `#if !NO_QR_SCANNER`), reorderable Custom Fields (`KeePassXC.CustomFieldOrder`), Additional URLs, Tags, Override URL, Expiry picker, and Attachments.
  - Full `AppTask` compatibility (`SearchUrlTask`, `AttachFileToEntryTask`, `SelectEntryTask`, `CreateEntryThenCloseTask`, `MoveElementsTask`) via `IEntryActivityHost`.
- **Template Manager & Editor (`ModernTemplateManagerActivity` / `ModernTemplateEditorActivity`)**:
  - Unified view of vault templates and KeePassXC's 5 built-in templates (`Credit Card` icon `66`, `Bank Account` icon `37`, `Secure Note` icon `44`, `Wi-Fi Network` icon `1`, `Identity` icon `9`).
  - **Save Entry as Template…** extracts custom/template schemas and `KeePassXC.CustomFieldOrder` while stripping live passwords, protected values, TOTP secrets, passkey keys, and personal notes.

### 3. KeePassXC Modern & Legacy KP2A Compatibility
- **Lazy Built-In Materialization**: KeePassXC's 5 built-in templates are presented virtually with zero database-open nag dialogs; selecting one only materializes an `_etm_template=1` entry into the database's `EntryTemplatesGroup` (`Templates`) when the user saves a new entry or explicitly customizes the template.
- **Custom Field Ordering**: Reads and persists `KeePassXC.CustomFieldOrder` JSON arrays in `PwEntry.CustomData`.
- **Legacy KP2A Templates & GUID Links**: Supports both 32-character uppercase hex and braced/hyphenated GUIDs in `_etm_template_uuid`, plus KP2A special template keys (`@exp_date`, `@tags`, `@override`, `@confirm`, `KP2A_TemplateId`).

### 4. KeePassXC Modern Palette & Security Hygiene
- **Light (`values/colors_modern.xml`) & Dark (`values-night/colors_modern.xml`)**: Neutral surfaces (`#F4F5F7` / `#FFFFFF` light, `#18191C` / `#23252A` dark) paired with KeePass green accents (`#4C7D1E` light, `#6EC052` dark) and optional Material You dynamic color override (`use_dynamic_colors_key`).
- **Security**: All Modern activities inherit `LockCloseActivity` (`FLAG_SECURE` + lock timeout enforcement), apply `SetNoPersonalizedLearning` / `flagNoPersonalizedLearning`, copy via `CopyToClipboardService.CopyValueToClipboardWithTimeout`, scrub revealed secrets, TOTP timers, and QR modals in `ScrubSensitiveState()` on `OnPause`/`OnDestroy`/Lock, and render notes strictly as plain text.

---

## Side-by-Side Installation Option (`ModernSideBySide=true`)
By default, builds keep upstream package IDs (`keepass2android.keepass2android` / `keepass2android.keepass2android_nonet`). Passing `ModernSideBySide=true` builds an isolated side-by-side package that can be installed alongside upstream Keepass2Android:
- **Net**: `keepass2android.modern` (`KP2A Modern`)
- **NoNet**: `keepass2android.modern_nonet` (`KP2A Modern Offline`)

---

## Building & Testing on Linux / macOS / CI

```bash
# Run cross-platform autofill + Modern Core & KDBX round-trip unit tests
./scripts/dev/test.sh

# Build Debug builds (default manifest kept on NoNet)
./scripts/dev/build.sh NoNet Debug
./scripts/dev/build.sh Net Debug

# Package signed Release APKs (upstream IDs & side-by-side IDs)
./scripts/dev/build.sh NoNet Release apk false Web
./scripts/dev/build.sh Net Release apk false Web
./scripts/dev/build.sh Net Release apk true Web

# Restore default NoNet AndroidManifest link before committing
./scripts/dev/build.sh NoNet Debug manifestlink false
```
