# Android Black-Box E2E Tests

Automated black-box UI end-to-end tests that install and drive the real built **KeePassWM** APK on a real Android emulator (in GitHub Actions CI via KVM) or a local Android emulator.

> **Safety guard (emulator-only by default):** Because the suite runs `pm clear` on `io.github.wmdanor.keepasswm` / `io.github.wmdanor.keepasswm_nonet`, it checks `ro.kernel.qemu` / `ro.boot.qemu` before installing or clearing anything and **refuses to run on physical Android devices by default**. Only pass `--allow-device-data-loss` on a dedicated test device whose KeePassWM app data (settings and any stored databases) may be erased.

## Design
- **Minimal proven driver:** Uses standard Android SDK `adb`, Python 3's standard library (`unittest`, `xml.etree.ElementTree`, `subprocess`), and [`uiautomator2`](https://github.com/openatx/uiautomator2) (`==3.15.2`, MIT license, pinned in `tests/e2e/requirements.txt`). Built-in `adb shell uiautomator dump` hardcodes `waitForIdle(1000, 10000)` in AOSP and stalls on screens with live 1-second TOTP countdowns (`ModernEntryActivity`); `uiautomator2` drives Android's `UiAutomation` API via a lightweight `u2.jar` (`app_process`) with `waitForIdleTimeout=0`.
- **Real Release APK:** Builds a genuine `Release` APK targeting `android-x64` (`RuntimeIdentifier=android-x64`) signed with an ephemeral keystore generated at build time via `keytool` and cleaned up on exit.
- **100% synthetic test fixture:** [`fixtures/e2e_test_vault.kdbx`](fixtures/e2e_test_vault.kdbx) is built from the plain-text XML source [`fixtures/e2e_test_vault.xml`](fixtures/e2e_test_vault.xml) using [`generate_fixture.sh`](generate_fixture.sh) (`keepassxc-cli import --decryption-time 100`). All credentials, URLs (`.test` RFC 2606), and TOTP secrets are synthetic made-up data:
  - Master password: `e2e-test-master-pass`
  - Entries: `Alpha Login` (Favorite, `#work`, TOTP, custom field `Recovery Hint`), `Beta Weak Login` (intentionally weak password for health/filter tests), `Work Apps / Gamma Portal` (subfolder entry).

## Covered Flows
1. **Cold launch start screen:** `pm clear` + launcher start verifies KeePassWM branding and `Open File` / `Create New Database` buttons render cleanly without crashing.
2. **Open & unlock vault:** Pushes a fresh copy of `e2e_test_vault.kdbx` to `/sdcard/Download/`, opens it via **Open file... → System file picker** (Android SAF), verifies a wrong password keeps the vault locked, and unlocks with the synthetic master password into `ModernVaultActivity`.
3. **Quick filter chips & search:** Exercises `Favorites`, `2FA`, and `All` chips, live search filtering (`Gamma`), and search clear.
4. **Entry detail, TOTP, masking & clipboard copy:** Verifies plain-text fields (`UserName`, custom field `Recovery Hint`), asserts the password is masked by default, reveals the live 6-digit TOTP code + countdown, taps `Copy Username` (`CopyToClipboardService`), and pastes into the vault search bar (`KEYCODE_PASTE`) to verify `alice@alpha.example.test` reached the clipboard.
5. **Create & edit entry round-trip:** Creates a new `Login (Standard)` entry via the FAB, saves to the `.kdbx` vault, reopens it, edits its title, and saves again.
6. **Browse & Tools tabs:** Drills into the `Work Apps` folder on `Browse`, resets to root by re-tapping `Browse`, switches to `Tools`, and verifies the live Password / Passphrase generator and strength badge.
7. **Dark / Light theme switch:** Toggles Android night mode (`cmd uimode night yes/no`), verifies the vault stays responsive without crashing, and captures Light and Dark screenshots.
8. **Vault lock & zero-crash verification:** Locks the vault via `btn_lock_vault`, confirms vault entries disappear from the UI hierarchy (closes the DB if `QuickUnlock` blocks on an unsecured emulator and confirms relaunching still requires unlock), and scans `logcat` for any fatal `AndroidRuntime` or `mono-rt` crash.
9. **Re-unlock disk persistence verification:** Re-unlocks the closed `e2e_test_vault.kdbx` file from storage and verifies `Delta Edited Entry` and its username `dave@delta.example.test` persisted on disk.
10. **Lock during the merge question:** Replaces the file like another device while an entry is edited, locks the app at the "Merge changes?" question, and verifies the edit is merged after unlocking.
11. **Password changed on another device:** Replaces the file with [`fixtures/e2e_changed_password.kdbx`](fixtures/e2e_changed_password.kdbx) (master password `e2e-changed-master-pass`) while an entry is edited, saves with "Yes, merge", enters the new password when asked, and verifies the new password opens the database with the edit.

## Running Locally

```bash
# Install pinned uiautomator2 driver (once)
python3 -m venv .e2e-venv
.e2e-venv/bin/pip install -r tests/e2e/requirements.txt

# Run offline unit tests for the ADB/UIAutomator XML driver
python3 -m unittest discover -s tests/e2e -p 'test_*.py' -v

# Build an android-x64 Release APK and run against a running x86_64 emulator
E2E_PYTHON=.e2e-venv/bin/python ./scripts/dev/test-e2e.sh

# Or run against an already-built APK on a specific emulator serial
E2E_PYTHON=.e2e-venv/bin/python ./scripts/dev/test-e2e.sh --apk dist/keepasswm-e2e-x64.apk --serial emulator-5554

# Only on a dedicated physical test device whose KeePassWM data may be erased:
E2E_PYTHON=.e2e-venv/bin/python ./scripts/dev/test-e2e.sh --abi android-arm64 --allow-device-data-loss

# Regenerate the synthetic KDBX4 fixture after editing fixtures/e2e_test_vault.xml
./tests/e2e/generate_fixture.sh
```
