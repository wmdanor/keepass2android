# Cross-Platform UX Architecture Decisions (`wmdanor/keepasswm-android` ↔ `wmdanor/keepasswm-desktop`)

This document captures the vault organization, navigation, and styling decisions established during the **Keepass2Android Modern UI (`modern-ui`)** overhaul so the [`wmdanor/keepasswm-desktop`](https://github.com/wmdanor/keepasswm-desktop) desktop Modern UI (`src/gui2/ModernWindow`) agent can evolve desktop and mobile into a single cohesive 1Password-style experience on top of standard KDBX files.

---

## 1. Problems Identified in the Initial 4-Tab Mobile Design

User testing of the initial 4-tab Modern UI (`Items | Categories | Folders | Tools`) uncovered three structural UX mismatches between 1Password-style browsing and KeePass databases:

1. **Disjointed Cross-Tab Jumping ("Jumping Between Worlds")**
   - Tapping an item in **Categories** or a Watchtower metric in **Tools** forcibly switched tabs into **Items** with an inline sub-filter banner (`← Back` / `Cancel`).
   - Users could not reach or inspect that sub-state directly from **Items**, and pressing Back discarded context rather than returning naturally to where the tap originated.
2. **Competing `Categories` vs `Folders` Hierarchies**
   - In KeePass, entries live inside hierarchical **Groups (Folders)**, whereas 1Password organizes primarily by **Item Type / Template** and optional vaults/collections/tags.
   - Splitting **Categories** and **Folders** into two separate top-level tabs forced users to hunt across two parallel trees and gave KDBX folders (which often include internal system groups like `Templates` and `Recycle Bin`) too much top-level friction when users really want fast search or template/type filtering.
3. **Friction Returning to Root & Triggering Search**
   - Tapping the active **Folders** tab icon while deep inside subfolders did not pop back to root (requiring repeated manual Back taps).
   - Reaching the search field one-handed at the top of the screen needed a faster shortcut from the bottom navigation bar.

---

## 2. Adopted Android Architecture (`Items | Browse | Tools`)

Keepass2Android Modern UI (`modern-ui`) consolidates vault navigation into **3 distinct, non-overlapping tabs** with zero hidden cross-tab jumps:

### Tab 1 — `Items` (Flat Vault Feed + Quick Type/Template Chips)
- Displays **all active (non-recycled, non-template-definition) entries** in a single flat list sorted alphabetically or by user preference.
- **Visible Horizontal Quick Filter Chip Bar** directly beneath the search field:
  - `All` · `Favorites` · `Logins` · `2FA` · `Passkeys` · *(active KDBX & built-in Templates with entries)*
  - Tapping a chip filters **Items** immediately in place; tapping an active chip again resets to `All`.
- **Search Shortcut**:
  - Live search bar supports prefix syntax (`title:`, `user:`, `url:`, `tag:`, `group:`, `is:totp`, `is:passkey`, `is:expired`, `is:expiring`, `is:weak`, `is:reused`).
  - **Tapping the `Items` bottom navigation / rail tab** while already on `Items` at the top of the list (or double-tapping within `650 ms` from any scroll position or tab) focuses the search input and opens the soft keyboard; a single re-tap while scrolled down smooth-scrolls to the top of the list.

### Tab 2 — `Browse` (Unified Organization Directory + Self-Contained Drill-Down)
- Merges **Categories**, **Templates**, **Folders**, **Tags**, and **Watchtower & Trash** into one hierarchical directory (`BrowseDrillKind`: `Root` → `Filter` or `Root` → `Folder`):
  1. **Item Types & Templates** *(Primary section)*:
     - `Favorites`, `Logins`, `Two-Factor (2FA)`, `Passkeys`
     - All built-in & vault-saved Templates
     - `Manage Templates…` quick entry
  2. **Folders** *(Optional KDBX structure)*:
     - Top-level user groups under database `Root`
     - **System group hiding**: `EntryTemplatesGroup` and `RecycleBin` (plus recycled groups) are excluded from the user `Folders` section so internal KDBX housekeeping does not clutter Browse.
     - Recursive active entry count badge + subfolder summary subtitle + `⋮` folder menu (`Edit`, `Move`, `Delete`) + `+ New Folder…` action row.
  3. **Tags**:
     - Non-`Favorite` entry tags sorted alphabetically.
  4. **Watchtower & Trash**:
     - `Weak Passwords`, `Reused Passwords`, `Expired`, `Expiring Within 30 Days`, `Recycle Bin`.
- **Self-Contained Navigation Rules**:
  - Tapping any row in **Browse** drills down **inside Browse** (`Filter` list or `Folder` tree) with a cohesive breadcrumb header (`← Back` button, title, item count badge, and `+ Folder` button inside folders). It **never** jumps to `Items` and **never** mutates `Items`'s chip filter.
  - Typing in the search bar while on **Browse** filters the active Browse root directory or drilled-in list **in place** without jumping to `Items`.
  - **Re-tapping the `Browse` tab** immediately pops back to **Browse Root** from any folder depth or filter drill-down (or resets `MoveElementsTask` target back to Root). Once at **Browse Root**, re-tapping `Browse` matches `Items`: smooth-scrolls to top if scrolled down, or focuses the search input and opens the soft keyboard when at the top (or on double-tap within `650 ms`). System Back steps cleanly `Subfolder → Parent Folder → Browse Root → Items`.

### Tab 3 — `Tools` (Generator, Vault Watchtower Summary, & Settings)
- Interactive Random & Diceware Passphrase generator (`PassphraseGeneratorEngine`).
- Vault Password Health (**Watchtower**) summary rows: tapping a health metric drills cleanly into **Browse** (`BrowseDrillKind.Filter`) rather than leaving an unlinked orphan sub-mode on `Items`.
- Direct shortcuts for Template Management, Folder Creation, Database Settings, App Settings, and Classic UI switching.

### Context-Aware Creation (`+` FAB)
- **Browse → drilled into a `Template` filter**: tapping `+` launches the item editor pre-bound to that template immediately.
- **Browse → drilled into a `Folder`**: tapping `+` creates the new entry (or subfolder) directly inside that `_currentFolder`.
- **Items / Browse Root**: tapping `+` lets you choose `Login (Standard)` or any Template and saves into `Root` (users can still assign or change the KDBX folder anytime inside the editor).

---

## 3. UI & Styling Cohesiveness Standard (Android Baseline)

Every interactive control across dialogs, forms, unlock screens, and detail views uses a single shared visual language (`ModernUiWidgets` + `styles_modern.xml` / `themes_modern.xml`):
- **Cards & Dialogs**: `14dp` rounded corners, `1dp` `modern_border_subtle` stroke, ripple feedback (`modern_ripple`), `ThemeOverlay.Kp2a.ModernAlertDialog` on every `MaterialAlertDialogBuilder` and popup menu.
- **Buttons**: Elevation-free (`0dp`), `@null` stateListAnimator, zero vertical insets, `10dp` corners (`Primary` green fill, `Tonal` soft green fill, `Outlined` bordered surface, `Danger` tinted red border for destructive actions) — no raw square `SetBackgroundColor` buttons or oversized pill buttons.
- **Inputs & Dropdowns**: `10dp` bordered fields (`modern_search_bar_bg` / `modern_card_bg`), unified `modern_spinner_bg` dropdown containers with trailing chevron (`ic_modern_chevron_down_20`) and themed dropdown popup rows (`modern_spinner_item` / `modern_spinner_dropdown_item`).
- **Selection Controls**: Accent-tinted `CheckBox`, `RadioButton`, and `SeekBar` (`modern_accent_primary`) in both Light and Dark themes.
- **Icons on Light/Dark Surfaces**: Automatically tint monochrome/white built-in KeePass icon sets with primary text color on light tiles while leaving custom database icons and dark-mode icons untouched.
- **Opt-In Quiet Notifications**: Default non-essential notifications off in Modern mode, with a single unified `Notifications` settings screen and automatic timeout dismissal.

---

## 4. Guidance for Adapting Desktop `wmdanor/keepasswm-desktop` (`src/gui2/ModernWindow`)

When updating the [`wmdanor/keepasswm-desktop`](https://github.com/wmdanor/keepasswm-desktop) desktop Modern UI to stay aligned with this mobile workflow:

1. **Shift Sidebar Priority from Folder-First to Type/Template-First**
   - Keep `All Items` + `Favorites` at the top, followed immediately by **Item Types & Templates** (`Logins`, `2FA / TOTP`, `Passkeys`, and custom/built-in Templates), then **Folders** (collapsible section), **Tags**, and **Watchtower / Trash**.
   - Avoid treating the nested KDBX folder tree as the default focal navigation; many users organize strictly via search and templates while leaving groups flat or minimal.
2. **Add a Horizontal Quick Filter Chip Bar Above the Entry List**
   - Render a lightweight chip strip above the main desktop item list (`All`, `Favorites`, `Logins`, `2FA`, `Passkeys`, plus active vault templates) when viewing `All Items` so users can slice types/templates in one click without changing their sidebar selection.
3. **Exclude System Groups (`EntryTemplatesGroup` & `RecycleBin`) from the `Folders` Tree**
   - Hide `db->metadata()->entryTemplatesGroup()` and `db->metadata()->recycleBinGroup()` from the user-facing `Folders` sidebar section so Template definitions live exclusively under **Item Types & Templates** / `Manage Templates…`, and recycled entries appear only under **Trash**.
4. **Never Jump Sidebar Selection Into Unlinked Sub-Modes**
   - Clicking a Watchtower alert (Weak, Reused, Expired, Expiring Soon) or Template row should highlight that exact canonical sidebar item (or clear header chip) and keep Breadcrumb / Back / Sidebar selection 100% consistent.
5. **Root Pop & Quick Search Parity**
   - Re-clicking the active top-level category (or `Browse` / `All Items` header) should reset sub-filters / scroll to top cleanly; preserve instant keyboard shortcut focus to search (`Ctrl+F` / `/`) matching mobile's double-tap `Items` shortcut.
6. **Context-Aware `+ New Item`**
   - Creating an item while filtered to a specific Template should pre-select that template immediately; creating while inside a specific Folder should target that folder; otherwise default to Root with an inline folder picker.

---

## 5. Shared KDBX Compatibility Contract (Do Not Break)

UX convergence is strictly a **UI presentation & discovery layer**. Both Android and Desktop must preserve full KDBX interoperability with each other and upstream KeePassXC / Keepass2Android:
- **KDBX Groups Always Intact**: Even when users organize primarily via Templates and Search, all KDBX group UUIDs, parent hierarchies, and entry group memberships remain untouched during reads, edits, and cloud sync.
- **Templates**: Stored as entries under `EntryTemplatesGroup` with `_etm_template = 1`. Built-in KeePassXC templates (`Credit Card` icon `66`, `Bank Account` icon `37`, `Secure Note` icon `44`, `Wi-Fi Network` icon `1`, `Identity` icon `9`, `SSH Key` icon `30`) are shown virtually and **materialized lazily** only on first entry creation or template customization.
- **Template Linkage & Field Order**: `_etm_template_uuid` (both 32-char uppercase hex and hyphenated/braced GUID forms accepted; `KP2A_TemplateId` also supported on Android) and `KeePassXC.CustomFieldOrder` JSON array in `PwEntry.CustomData`.
- **Metadata Attributes**:
  - Favorites: `"Favorite"` tag in `Entry::tags`.
  - TOTP: Standard `otp` URI string (with legacy `TOTP Seed` / `TOTP Settings` read compatibility).
  - Passkeys: `KPEX_PASSKEY_*` protected/string fields.

---

## 6. Shared SSH Key (`builtin:ssh-key`) & `KeeAgent.settings` Contract

Desktop (`wmdanor/keepasswm-desktop` `modern-ui`) and Android (`wmdanor/keepasswm-android` `modern-ui`) share a unified native **SSH Key** entry contract built on standard KeePassXC / KeeAgent KDBX storage:

- **Entry Detection**: An entry is treated as an `SSH Key` if **any** of the following hold:
  1. `KP2A_TemplateId` equals `"builtin:ssh-key"` (case-insensitive),
  2. Resolved KDBX template (`_etm_template_uuid`) has title `"SSH Key"` (case-insensitive), or
  3. The entry contains a binary attachment named `KeeAgent.settings` (preserving compatibility with legacy/Classic KeePassXC SSH entries).
- **Built-in Schema (`builtin:ssh-key`, icon `30` Terminal)**:
  - Ordered fields: `0: Key Type` (Inline), `1: Fingerprint` (Inline), `2: Public Key` (Multiline), `3: Password` (labeled **Passphrase**, Protected Inline).
  - Empty login fields (`Username`, `URL`, `TOTP`) remain hidden unless populated; in the editor, `Password` is labeled **Passphrase (optional)**.
- **Smart List Subtitle**: When `Username` is empty, list rows display `Key Type · <Fingerprint>`, truncating fingerprints longer than 22 characters to the first 18 characters + `…` (e.g., `Ed25519 · SHA256:AqTp1vvRRg…`).
- **Private Key Attachment Protection (Mobile & Desktop)**:
  - `KeeAgent.settings` XML is parsed defensively (DTDs and external entities prohibited; malformed XML fails safely without crashing or hiding unrelated attachments).
  - Both `KeeAgent.settings` and the referenced private key attachment (`<SelectedType>attachment</SelectedType>` → `<AttachmentName>`) are **hidden from generic Attachments** in view and edit flows, and **preserved byte-for-byte** on mobile edits.
  - On Android, the private key is rendered in a dedicated **Private Key** card (masked by default as `••••••••`, read-only *"Desktop SSH Agent key"* caption + read-only policy chips). It **never** triggers `ACTION_VIEW`, external app intents, or cache temp files; Reveal renders UTF-8 PEM/OpenSSH text strictly inline inside the `FLAG_SECURE` window (or `Binary private key (<N> bytes)` for non-UTF-8 keys) and re-masks on background/lock/pause; Copy Private Key requires explicit confirmation and uses `CopyToClipboardService` (`EXTRA_IS_SENSITIVE = true` + auto-clear timeout); optional Export uses Android Storage Access Framework (`ACTION_CREATE_DOCUMENT`) behind a confirmation warning.
  - **Scope boundary**: Android does not implement an SSH agent daemon or inline key generation/PEM import editor; those remain desktop workflows.

---

## 7. Android Self-Bootstrapping SFTP Sync (In-Database SSH Keys)

Android Modern UI supports bootstrapping SFTP vault synchronization directly from an unlocked local `.kdbx` seed file using an `SSH Key` entry stored inside the database itself:
- **Zero-Disk-Persistence Invariant**: Private keys and passphrases never leave the encrypted `.kdbx` (never written to `user_keys/`, cache, or `SharedPreferences`). SFTP `key=vault:auto` or `key=vault:<ENTRY_UUID>` selectors resolve ephemeral `byte[]` identities from the unlocked `Database` into an isolated JSch session in memory and zero all key buffers immediately after handshake.
- **Unlock-First Local Cache**: Opening a `key=vault:*` SFTP database always decrypts the local cached `.kdbx` first (preserving master password, key file, and hardware key credentials) and defers `SynchronizeCachedDatabase` until immediately after unlock. Locking the vault revokes access to vault SSH identities immediately.

---

## 8. Websites and Apps Linked to an Entry

Both apps show the links of an entry in one **Websites & Apps** section, never as custom fields, and match them in the same way.

**Entry fields.** All of them are read. Fields of links which didn't change are never renamed.

| Field | Content | Written by |
| :--- | :--- | :--- |
| `URL` | Main website, sometimes `androidapp://<package>` | all |
| `KP2A_URL` | Website | KeePassXC, for the first additional URL |
| `KP2A_URL_<number>`, `KP2A_URL_<name>` | Website | Keepass2Android, KeePassXC |
| `AndroidApp<number>` | `androidapp://<package>` | Keepass2Android |
| `AndroidApp`, `AndroidApp_<number>` | Package name | KeePassDX, and passkeys in this fork |
| `AndroidApp Signature`, `AndroidApp Signature_<number>` | Certificate fingerprints of that app | KeePassDX, and passkeys in this fork |

**Writing**
- A new website is saved as `KP2A_URL_<number>`, starting at 1, and a new app as `AndroidApp<number>` with `androidapp://<package>`.
- When the links of an entry are edited, `KP2A_URL` gets a number, because older Keepass2Android versions show it as a custom field.
- Only a verified app gets an `AndroidApp Signature`. It allows the app to use the entry's passkey, so it is removed together with the app and never kept for another one.

**Showing apps on Android**
- An app is picked from the list of apps with a launcher icon. The manifest declares that query, so the app doesn't need `QUERY_ALL_PACKAGES`. An app from another device can be added by its full package name.
- An app is shown with its icon and name, and always with its package name, because any app can use the name of another one. An app which isn't installed only has its package name.

**Matching**
- Only these fields count, never titles, notes or other fields.
- Hosts are read with the built-in URL parser (`System.Uri`, `QUrl`) and compared as a whole. A link is valid for its own host and for subdomains of it, but not for the parent domain. An address which the parser rejects never matches.
- Package names are case-sensitive identifiers and compared as a whole.
- KeePassXC also supports additional URLs with `*` or in quotes for an exact match. Android shows and keeps them, but a `*` in the host or a quoted URL never matches there. Paths are ignored on Android, because it only knows the domain.
