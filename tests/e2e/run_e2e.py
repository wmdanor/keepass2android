#!/usr/bin/env python3
"""Black-box Android E2E test suite for KeePassWM Modern UI.

Drives the real compiled KeePassWM APK on an Android emulator or device using
only standard Android SDK `adb` + built-in `uiautomator` and Python's stdlib.
All fixture data and credentials are 100% synthetic made-up values.
"""

from __future__ import annotations

import argparse
import os
import re
import sys
import time
import unittest
from pathlib import Path
from typing import Callable, Optional

from adb_ui import (
    AdbUiDevice,
    UiNode,
    detect_adb_serial,
    find_fatal_crashes,
    find_nodes,
)

# Synthetic made-up fixture credentials (matches tests/e2e/fixtures/e2e_test_vault.xml)
FIXTURE_MASTER_PASSWORD = "e2e-test-master-pass"
CHANGED_MASTER_PASSWORD = "e2e-changed-master-pass"
ALPHA_TITLE = "Alpha Login"
ALPHA_USER = "alice@alpha.example.test"
ALPHA_PASS = "Tr0ub4dor&Alpha99!Test"
ALPHA_URL = "https://alpha.example.test/login"
ALPHA_CUSTOM_KEY = "Recovery Hint"
ALPHA_CUSTOM_VAL = "Synthetic blue oak 42"
BETA_TITLE = "Beta Weak Login"
GAMMA_TITLE = "Gamma Portal"
WORK_FOLDER = "Work Apps"

CREATED_TITLE = "Delta Created Entry"
CREATED_USER = "dave@delta.example.test"
CREATED_PASS = "DeltaE2ePass2026"
CREATED_URL = "https://delta.example.test"
EDITED_TITLE = "Delta Edited Entry"
KEPT_TITLE = "Delta Kept Entry"
SECOND_QUICK_TITLE = "Beta Quick Edited"
LAST_TITLE = "Delta Last Entry"
LINK_HINT = "https://example.com or androidapp://com.example.app"
REMOVE_LINK = "Remove website or app"
# More than fits into three lines of a message
INVALID_LONG_URL = "https://exa mple.test/" + "long" * 50

_TOTP_CODE_RE = re.compile(r"^\d{3}\s?\d{3}$")
_TOTP_COUNTDOWN_RE = re.compile(r"^\d{1,2}s$")


class E2EConfig:
    serial: str = ""
    package: str = "io.github.wmdanor.keepasswm"
    apk_path: Optional[Path] = None
    fixture_path: Path = Path(__file__).resolve().parent / "fixtures" / "e2e_test_vault.kdbx"
    artifacts_dir: Path = Path("/tmp/keepasswm-e2e-artifacts")
    skip_install: bool = False
    allow_device_data_loss: bool = False


class KeePassWmAndroidE2ETests(unittest.TestCase):
    """Ordered end-to-end user journey tests against the real built KeePassWM APK."""

    device: AdbUiDevice
    remote_vault_path: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.device = AdbUiDevice(
            serial=E2EConfig.serial,
            artifacts_dir=E2EConfig.artifacts_dir,
        )
        cls.device.adb("wait-for-device", timeout=60.0)
        if not E2EConfig.allow_device_data_loss and not cls.device.is_emulator():
            raise RuntimeError(
                f"Refusing to run destructive E2E tests (adb install / pm clear) on non-emulator "
                f"device {E2EConfig.serial!r} for package {E2EConfig.package!r}. "
                "Target an Android emulator, or pass --allow-device-data-loss ONLY on a dedicated "
                "test device whose KeePassWM app data may be erased."
            )

        cls.device.prepare_for_tests()
        cls.device.set_night_mode(False)

        if not E2EConfig.skip_install:
            if E2EConfig.apk_path is None or not E2EConfig.apk_path.is_file():
                raise RuntimeError(f"APK file not found: {E2EConfig.apk_path}")
            # -r reinstalls cleanly; -g grants runtime permissions (e.g. POST_NOTIFICATIONS on API 33+)
            cls.device.adb("install", "-r", "-g", str(E2EConfig.apk_path), timeout=120.0)

        cls.remote_vault_path = "/sdcard/Download/e2e_test_vault.kdbx"
        cls.device.clear_logcat()

    @classmethod
    def tearDownClass(cls) -> None:
        try:
            cls.device.set_night_mode(False)
            logcat = cls.device.read_logcat()
            (E2EConfig.artifacts_dir / "full_logcat.txt").write_text(
                logcat[-262144:], encoding="utf-8"
            )
        except Exception:
            pass

    def _assert_no_fatal_crashes(self) -> None:
        logcat = self.device.read_logcat()
        crashes = find_fatal_crashes(logcat, E2EConfig.package)
        self.assertEqual(
            crashes,
            [],
            f"Detected fatal crash(es) in logcat for {E2EConfig.package}:\n" + "\n---\n".join(crashes),
        )

    def _push_fresh_fixture(self) -> None:
        if not E2EConfig.fixture_path.is_file():
            self.fail(f"Synthetic KDBX fixture missing: {E2EConfig.fixture_path}")
        remote_dir = os.path.dirname(self.remote_vault_path)
        self.device.shell("mkdir", "-p", remote_dir)
        self.device.shell("rm", "-f", self.remote_vault_path, check=False)
        self.device.adb("push", str(E2EConfig.fixture_path), self.remote_vault_path, timeout=30.0)
        ls_out = self.device.shell("ls", "-l", self.remote_vault_path)
        self.assertIn("e2e_test_vault.kdbx", ls_out)

    def _open_fixture_via_system_file_picker(self) -> None:
        """Opens e2e_test_vault.kdbx using the real Android SAF file picker flow."""
        self.device.tap(
            short_id="start_open_file",
            timeout=15.0,
            description="Open file... button on start screen",
        )
        self.device.tap(
            text="System file picker",
            timeout=15.0,
            description="System file picker storage option",
        )
        time.sleep(1.0)
        if find_nodes(self.device.dump_nodes(), text="Select the storage type"):
            self.device.tap(
                text="System file picker",
                timeout=10.0,
                description="Retry System file picker after activity settle",
            )
            time.sleep(1.0)
        self.device.wait_until_gone(text="Select the storage type", timeout=10.0)

        # Wait for Android DocumentsUI to appear
        time.sleep(0.8)
        nodes = self.device.dump_nodes()
        file_nodes = find_nodes(nodes, text="e2e_test_vault.kdbx")
        if not file_nodes:
            # Navigate to Downloads via DocumentsUI drawer or root chips
            roots_btn = find_nodes(nodes, content_desc="Show roots")
            if roots_btn:
                self.device.tap_node(roots_btn[0])
                time.sleep(0.6)
                nodes = self.device.dump_nodes()
            dl_nodes = find_nodes(nodes, text="Downloads")
            if dl_nodes:
                self.device.tap_node(dl_nodes[0])
                time.sleep(0.8)
            else:
                # Fallback: navigate into internal storage -> Download
                storage_nodes = find_nodes(nodes, text_contains="sdk_gphone") or find_nodes(
                    nodes, text_contains="Pixel"
                )
                if storage_nodes:
                    self.device.tap_node(storage_nodes[0])
                    time.sleep(0.6)
                    self.device.tap(text="Download", timeout=8.0, description="Download folder")
                    time.sleep(0.6)

        self.device.tap(
            text="e2e_test_vault.kdbx",
            timeout=15.0,
            description="e2e_test_vault.kdbx in Android system file picker",
        )

    def _unlock_on_password_screen(self, password: str, *, clear_first: bool = False) -> None:
        pwd_edit = self.device.wait_for(
            short_id="password_edit",
            timeout=20.0,
            description="PasswordActivity password_edit",
        )
        self.device.enter_text(pwd_edit, password, clear_first=clear_first)
        self.device.tap(short_id="pass_ok", timeout=10.0, description="Unlock button (pass_ok)")

    def _replace_vault_like_another_device(self, version: Path) -> str:
        """Written in place, so that the app can still access the file. Returns the path of a copy."""
        other = "/data/local/tmp/e2e_other_version.kdbx"
        self.device.adb("push", str(version), other, timeout=30.0)
        self.device.shell(f"cat {other} > {self.remote_vault_path}")
        return other

    def _wait_for_upload(self, other: str) -> None:
        for _ in range(20):
            if self.device.shell(f"cmp -s {other} {self.remote_vault_path} || echo changed").strip():
                break
            time.sleep(1.0)
        else:
            self.fail("The merged database was not written to the file")

    def _reopen_closed_vault(self, password: str, unexpected: str) -> None:
        self.device.shell(
            "monkey", "-p", E2EConfig.package, "-c", "android.intent.category.LAUNCHER", "1", timeout=30.0
        )
        self.device.wait_for(
            predicate=lambda n: n.short_id in ("password_edit", "start_open_file"),
            timeout=20.0,
            description="Locked screen after closing the database",
        )
        nodes = self.device.dump_nodes()
        self.assertFalse(find_nodes(nodes, text=unexpected))
        if not find_nodes(nodes, short_id="password_edit"):
            # FileSelectActivity may still be redirecting automatically to PasswordActivity
            time.sleep(0.8)
            nodes = self.device.dump_nodes()
            self.assertFalse(find_nodes(nodes, text=unexpected))
        if not find_nodes(nodes, short_id="password_edit"):
            recent = find_nodes(nodes, text_contains="e2e_test_vault.kdbx")
            if recent:
                self.device.tap_node(recent[0])
            elif find_nodes(nodes, short_id="start_open_file"):
                self._open_fixture_via_system_file_picker()
        self._unlock_on_password_screen(password, clear_first=True)

    # ------------------------------------------------------------------
    # Test 01: Clean cold launch -> start screen renders branded UI
    # ------------------------------------------------------------------
    def test_01_cold_launch_start_screen(self) -> None:
        self.device.shell("pm", "clear", E2EConfig.package)
        # Re-grant POST_NOTIFICATIONS after pm clear on Android 13+
        self.device.shell(
            "pm", "grant", E2EConfig.package, "android.permission.POST_NOTIFICATIONS", check=False
        )
        self.device.shell(
            "monkey",
            "-p",
            E2EConfig.package,
            "-c",
            "android.intent.category.LAUNCHER",
            "1",
            timeout=30.0,
        )

        self.device.wait_for(
            short_id="start_open_file",
            timeout=25.0,
            description="Start screen Open File button",
        )
        nodes = self.device.dump_nodes()
        self.assertTrue(
            find_nodes(nodes, short_id="start_create"),
            "Expected start_create button on fresh launch screen",
        )
        self.assertTrue(
            find_nodes(nodes, text_contains="KeePassWM"),
            "Expected KeePassWM branding on start screen",
        )
        self.device.capture_screenshot("00_start_screen_light")
        self._assert_no_fatal_crashes()

    # ------------------------------------------------------------------
    # Test 02: Open synthetic KDBX4 vault, reject bad password, then unlock
    # ------------------------------------------------------------------
    def test_02_open_and_unlock_fixture_vault(self) -> None:
        self._push_fresh_fixture()
        self._open_fixture_via_system_file_picker()

        filename_node = self.device.wait_for(
            short_id="filename",
            timeout=20.0,
            description="PasswordActivity filename display",
        )
        self.assertIn("e2e_test_vault.kdbx", filename_node.text)

        # Negative check: wrong master password must keep the vault locked.
        self._unlock_on_password_screen("wrong-password-000", clear_first=False)
        time.sleep(1.5)
        nodes_after_bad = self.device.dump_nodes()
        self.assertFalse(
            find_nodes(nodes_after_bad, short_id="modern_recycler_view"),
            "Vault unexpectedly unlocked with a wrong master password",
        )
        # Dismiss any error dialog if one appeared, then confirm password_edit is still shown.
        ok_btns = find_nodes(nodes_after_bad, text="OK", clickable=True)
        if ok_btns:
            self.device.tap_node(ok_btns[0])
            time.sleep(0.3)

        # Positive check: real synthetic master password unlocks ModernVaultActivity.
        self._unlock_on_password_screen(FIXTURE_MASTER_PASSWORD, clear_first=True)

        self.device.wait_for(
            short_id="modern_recycler_view",
            timeout=30.0,
            description="ModernVaultActivity entry RecyclerView",
        )
        self.device.wait_for(
            text=ALPHA_TITLE,
            timeout=15.0,
            description="Alpha Login entry in unlocked vault",
        )
        nodes = self.device.dump_nodes()
        self.assertTrue(find_nodes(nodes, short_id="modern_bottom_nav"), "Bottom nav missing")
        self.assertTrue(find_nodes(nodes, text=BETA_TITLE), f"{BETA_TITLE!r} not listed")
        self.assertTrue(find_nodes(nodes, text=GAMMA_TITLE), f"{GAMMA_TITLE!r} not listed")

        self.device.capture_screenshot("01_vault_items_light")
        self._assert_no_fatal_crashes()

    # ------------------------------------------------------------------
    # Test 03: Quick Filter chips (Favorites / 2FA / All) & live search
    # ------------------------------------------------------------------
    def test_03_search_and_quick_filter_chips(self) -> None:
        self.device.wait_for(short_id="modern_recycler_view", timeout=10.0)

        # Filter by Favorites -> Alpha Login stays, Beta Weak Login disappears
        self.device.tap(text="Favorites", timeout=10.0, description="Favorites chip")
        self.device.wait_until_gone(text=BETA_TITLE, timeout=8.0)
        self.device.wait_for(text=ALPHA_TITLE, timeout=8.0)

        # Filter by 2FA -> Alpha Login stays (has TOTP), Beta Weak Login excluded
        self.device.tap(text="2FA", timeout=10.0, description="2FA chip")
        self.device.wait_until_gone(text=BETA_TITLE, timeout=8.0)
        self.device.wait_for(text=ALPHA_TITLE, timeout=8.0)

        # Back to All -> both Alpha Login and Beta Weak Login visible
        self.device.tap(text="All", timeout=10.0, description="All chip")
        self.device.wait_for(text=BETA_TITLE, timeout=8.0)
        self.device.wait_for(text=ALPHA_TITLE, timeout=8.0)

        # Search query filters list live
        search_input = self.device.wait_for(short_id="modern_search_input", timeout=10.0)
        self.device.enter_text(search_input, "Gamma", clear_first=False, hide_keyboard=True)
        self.device.wait_until_gone(text=ALPHA_TITLE, timeout=8.0)
        self.device.wait_for(text=GAMMA_TITLE, timeout=8.0)

        # Clear search button restores full list
        self.device.tap(short_id="btn_search_clear", timeout=10.0, description="Clear search button")
        self.device.wait_for(text=ALPHA_TITLE, timeout=8.0)
        self._assert_no_fatal_crashes()

    # ------------------------------------------------------------------
    # Test 04: Entry Detail — plain-text fields, masked password, live TOTP & copy
    # ------------------------------------------------------------------
    def test_04_entry_detail_totp_reveal_and_copy(self) -> None:
        self.device.tap(text=ALPHA_TITLE, timeout=10.0, description="Open Alpha Login detail")
        toolbar_title = self.device.wait_for(
            short_id="detail_toolbar_title",
            timeout=12.0,
            description="ModernEntryActivity toolbar title",
        )
        self.assertEqual(toolbar_title.text, ALPHA_TITLE)

        # Verify expected plain-text fields render and password is masked by default
        nodes = self.device.dump_nodes()
        self.assertTrue(
            find_nodes(nodes, text=ALPHA_USER),
            f"Expected username {ALPHA_USER!r} in entry detail",
        )
        self.assertFalse(
            find_nodes(nodes, text_contains=ALPHA_PASS),
            "Protected password must be masked by default in entry detail!",
        )

        # Verify live TOTP card is rendered with countdown (`<N>s`) and quick Copy 2FA action
        self.assertTrue(
            find_nodes(nodes, text="Copy 2FA"),
            "Expected 'Copy 2FA' quick action button for TOTP entry",
        )
        countdown_nodes = find_nodes(
            nodes, predicate=lambda n: bool(_TOTP_COUNTDOWN_RE.match(n.text.strip()))
        )
        self.assertTrue(countdown_nodes, "Expected live TOTP countdown badge (e.g. '24s')")

        # Reveal TOTP code (first Reveal button belongs to the TOTP card above fields)
        reveal_buttons = find_nodes(nodes, text="Reveal", clickable=True)
        self.assertGreaterEqual(len(reveal_buttons), 1, "Expected Reveal button(s) on detail screen")
        self.device.tap_node(reveal_buttons[0])
        self.device.wait_for(
            predicate=lambda n: bool(_TOTP_CODE_RE.match(n.text.strip())),
            timeout=8.0,
            description="Revealed 6-digit TOTP code",
        )

        # Tap 'Copy Username' quick action and verify it reaches the Android clipboard below
        self.device.tap(text="Copy Username", timeout=8.0, description="Copy Username quick action")
        time.sleep(0.4)

        # Scroll down to verify URL and custom field ('Recovery Hint' / 'Synthetic blue oak 42')
        self.device.scroll_to_find(text=ALPHA_CUSTOM_VAL, max_swipes=3)
        self.device.capture_screenshot("02_entry_detail_light")

        # Return to vault list and paste into the search bar to confirm clipboard contents
        self.device.tap(short_id="btn_detail_back", timeout=10.0, description="Entry detail Back")
        self.device.wait_for(short_id="modern_recycler_view", timeout=12.0)

        search_input = self.device.wait_for(
            short_id="modern_search_input",
            timeout=10.0,
            description="Vault search input for clipboard paste verification",
        )
        self.device.tap_node(search_input)
        time.sleep(0.3)
        self.device.shell("input", "keyevent", "KEYCODE_PASTE")
        pasted = self.device.wait_for(
            short_id="modern_search_input",
            text=ALPHA_USER,
            timeout=8.0,
            description=f"Pasted username {ALPHA_USER!r} in vault search input",
        )
        self.assertEqual(pasted.text, ALPHA_USER)

        self.device.tap(short_id="btn_search_clear", timeout=10.0, description="Clear pasted search")
        if self.device.is_ime_shown():
            self.device.press_back()
            time.sleep(0.2)
        self.device.wait_for(text=BETA_TITLE, timeout=8.0)
        self._assert_no_fatal_crashes()

    # ------------------------------------------------------------------
    # Test 05: Create a new entry, save to KDBX, reopen, edit & save
    # ------------------------------------------------------------------
    def test_05_create_and_edit_entry_roundtrip(self) -> None:
        self.device.tap(short_id="modern_fab_add", timeout=10.0, description="Add item FAB")
        self.device.tap(
            text="Login (Standard)",
            timeout=10.0,
            description="Login (Standard) template option",
        )

        title_edit = self.device.wait_for(
            short_id="modern_edit_title",
            timeout=12.0,
            description="ModernEntryEditActivity title field",
        )
        self._check_message_can_be_closed_and_swiped_away()
        self.device.enter_text(title_edit, CREATED_TITLE, clear_first=False, hide_keyboard=True)

        # Fill primary login fields created inside modern_edit_fields_container
        user_edit = self.device.wait_for(
            predicate=lambda n: n.class_name == "android.widget.EditText"
            and (n.text == "Username" or n.hint == "Username"),
            timeout=8.0,
            description="Entry edit Username EditText",
        )
        self.device.enter_text(user_edit, CREATED_USER, clear_first=False, hide_keyboard=True)

        pass_edit = self.device.wait_for(
            predicate=lambda n: n.class_name == "android.widget.EditText"
            and (n.text == "Password" or n.hint == "Password"),
            timeout=8.0,
            description="Entry edit Password EditText",
        )
        self.device.enter_text(pass_edit, CREATED_PASS, clear_first=False, hide_keyboard=True)

        url_edit = self.device.wait_for(
            predicate=lambda n: n.class_name == "android.widget.EditText"
            and (n.text == "URL" or n.hint == "URL"),
            timeout=8.0,
            description="Entry edit URL EditText",
        )
        self.device.enter_text(url_edit, CREATED_URL, clear_first=False, hide_keyboard=True)

        self._check_long_message_is_short_and_readable()

        # Save new entry: edit screen must close immediately without blocking on encryption/upload
        self.device.tap(short_id="btn_edit_save", timeout=10.0, settle_s=0, description="Save new entry")
        self.device.wait_until_gone(short_id="modern_edit_title", timeout=6.0, poll_interval=0.1)

        # Wait to return to ModernVaultActivity (or ModernEntryActivity -> back to vault)
        self.device.wait_for(
            text=CREATED_TITLE,
            timeout=20.0,
            description="Newly created entry visible after save",
        )
        nodes = self.device.dump_nodes()
        if not find_nodes(nodes, short_id="detail_toolbar_title"):
            self.device.tap(text=CREATED_TITLE, timeout=10.0, description="Open created entry")
            self.device.wait_for(short_id="detail_toolbar_title", timeout=12.0)

        # Verify persisted username on detail screen, then edit title
        self.device.wait_for(text=CREATED_USER, timeout=10.0)
        self.device.tap(short_id="btn_detail_edit", timeout=10.0, description="Edit created entry")

        edit_title_node = self.device.wait_for(short_id="modern_edit_title", timeout=12.0)
        self.device.enter_text(edit_title_node, EDITED_TITLE, clear_first=True, hide_keyboard=True)
        self.device.tap(short_id="btn_edit_save", timeout=10.0, settle_s=0, description="Save edited entry")
        self.device.wait_until_gone(short_id="modern_edit_title", timeout=6.0, poll_interval=0.1)

        # Wait for save to settle and verify edited title appears in vault list
        self.device.wait_for(text=EDITED_TITLE, timeout=20.0)
        nodes = self.device.dump_nodes()
        if find_nodes(nodes, short_id="btn_detail_back"):
            self.device.tap(short_id="btn_detail_back", timeout=8.0)
        self.device.wait_for(short_id="modern_recycler_view", timeout=12.0)
        self.device.wait_for(text=EDITED_TITLE, timeout=12.0)
        self._assert_no_fatal_crashes()

    def _check_long_message_is_short_and_readable(self) -> None:
        self.device.scroll_to_find(short_id="btn_add_link")
        time.sleep(0.5)
        self.device.tap(short_id="btn_add_link", timeout=8.0, description="Add link")
        link_edit = self.device.wait_for(
            predicate=lambda n: n.class_name == "android.widget.EditText" and n.hint == LINK_HINT,
            timeout=8.0,
            description="Empty link field",
        )
        self.device.enter_text(link_edit, INVALID_LONG_URL, hide_keyboard=True)

        self.device.tap(short_id="btn_edit_save", timeout=10.0, settle_s=0, description="Save with invalid link")
        message = self.device.wait_for(
            short_id="snackbar_text", timeout=6.0, poll_interval=0.1, description="Invalid address message"
        )
        self.device.tap_node(message)
        _, screen_height = self.device.screen_size()
        self.assertLess(message.bounds[3] - message.bounds[1], screen_height * 0.15, "Message covers too much")

        whole_message = self.device.wait_for(
            predicate=lambda n: n.short_id == "message" and n.text.startswith('"https://exa mple.test/long'),
            timeout=6.0,
            description="Dialog with the whole message",
        )
        self.assertIn("not a valid website address", whole_message.text)
        self.device.capture_screenshot("02_long_message_dialog")
        self.device.tap(short_id="button1", timeout=6.0, description="Close whole message")
        self.device.wait_until_gone(short_id="message", timeout=6.0)
        # The keyboard comes back with the link field and moves the button
        time.sleep(1.5)
        if self.device.is_ime_shown():
            self.device.press_back()
            time.sleep(0.5)
        self._close_message()
        button = self.device.tap(content_desc=REMOVE_LINK, timeout=8.0, description="Remove the invalid link")
        nodes = self.device.dump_nodes()
        self.assertFalse(find_nodes(nodes, content_desc=REMOVE_LINK), f"Link not removed by {button.bounds}")

    def _close_message(self) -> bool:
        buttons = find_nodes(self.device.dump_nodes(), short_id="snackbar_action")
        if buttons:
            self.device.tap_node(buttons[0])
        return bool(buttons)

    def _check_message_can_be_closed_and_swiped_away(self) -> None:
        """Runs on the editor without a title, where each tap on Save shows a message."""

        def show_message() -> UiNode:
            self.device.wait_until_gone(short_id="snackbar_text", timeout=10.0)
            self.device.tap(short_id="btn_edit_save", timeout=8.0, settle_s=0, description="Save without title")
            return self.device.wait_for(short_id="snackbar_text", timeout=6.0, poll_interval=0.1)

        def is_dismissed_by(action: Callable[[UiNode], None]) -> bool:
            action(show_message())
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                if not find_nodes(self.device.dump_nodes(), short_id="snackbar_text"):
                    return True
                time.sleep(0.1)
            return False

        def swipe(to_left: bool) -> Callable[[UiNode], None]:
            def action(message: UiNode) -> None:
                # Across the message, slowly enough for an emulator which draws only a few frames per second
                left, _, right, _ = message.bounds
                _, y = message.center
                start, end = (right - 10, 1) if to_left else (left + 10, width - 1)
                time.sleep(0.5)
                self.device.shell("input", "swipe", str(start), str(y), str(end), str(y), "500")
                for node in find_nodes(self.device.dump_nodes(), short_id="snackbar_text"):
                    print(f"  message was at {message.bounds}, after the swipe at {node.bounds}", flush=True)

            return action

        def close(_: UiNode) -> None:
            self.assertTrue(self._close_message(), "Message has no close button")

        width, _ = self.device.screen_size()
        # Reading the screen takes seconds here, so keep messages open long enough to see what closes them
        setting = ("secure", "accessibility_interactive_ui_timeout_ms")
        self.device.shell("settings", "put", *setting, "60000")
        try:
            show_message()
            time.sleep(5)
            message = find_nodes(self.device.dump_nodes(), short_id="snackbar_text")
            self.assertTrue(message, "Message did not stay open")
            close(message[0])

            for name, action in (("swiped right", swipe(False)), ("swiped left", swipe(True)), ("closed", close)):
                with self.subTest(name):
                    self.assertTrue(is_dismissed_by(action), f"Message cannot be {name}")
                self._close_message()
        finally:
            self.device.shell("settings", "delete", *setting)

    # ------------------------------------------------------------------
    # Test 06: Browse tab drill-downs & Tools tab generator/health
    # ------------------------------------------------------------------
    def test_06_browse_and_tools_tabs(self) -> None:
        # Switch to Browse tab
        self.device.tap(short_id="nav_modern_browse", timeout=10.0, description="Browse tab")
        time.sleep(0.6)
        self.device.scroll_to_find(text=WORK_FOLDER, max_swipes=4)
        time.sleep(0.5)

        # Drill into 'Work Apps' folder -> Gamma Portal is listed, breadcrumb shown
        self.device.tap(text=WORK_FOLDER, timeout=8.0, description="Work Apps folder")
        filter_label = self.device.wait_for(
            short_id="modern_filter_label",
            timeout=10.0,
            description="Browse folder breadcrumb label",
        )
        self.assertIn(WORK_FOLDER, filter_label.text)
        self.device.wait_for(text=GAMMA_TITLE, timeout=10.0)

        # Re-tap Browse tab to reset back to Browse root
        self.device.tap(short_id="nav_modern_browse", timeout=10.0, description="Re-tap Browse tab")
        self.device.wait_until_gone(short_id="modern_filter_bar", timeout=8.0)

        # Switch to Tools tab -> verify password generator, passphrase mode, and health card
        self.device.tap(short_id="nav_modern_tools", timeout=10.0, description="Tools tab")
        preview_random = self.device.wait_for(
            short_id="modern_gen_preview",
            timeout=10.0,
            description="Tools password generator preview",
        )
        self.assertTrue(preview_random.text.strip(), "Generator preview should not be empty")
        strength = self.device.wait_for(short_id="modern_gen_strength", timeout=8.0)
        self.assertTrue(strength.text.strip(), "Generator strength pill should not be empty")

        # Switch generator to Passphrase mode
        self.device.tap(
            short_id="btn_gen_mode_passphrase",
            timeout=8.0,
            description="Passphrase mode button",
        )
        time.sleep(0.4)
        preview_passphrase = self.device.wait_for(short_id="modern_gen_preview", timeout=8.0)
        self.assertNotEqual(
            preview_passphrase.text,
            preview_random.text,
            "Switching to Passphrase mode should regenerate the preview",
        )

        self.device.capture_screenshot("03_tools_light")

        # A message stays above the navigation bar
        nav = self.device.wait_for(short_id="modern_bottom_nav", timeout=8.0)
        self.device.tap(short_id="btn_gen_copy", timeout=8.0, description="Copy generated password")
        message = self.device.wait_for(short_id="snackbar_text", timeout=6.0, poll_interval=0.1)
        self.assertLessEqual(message.bounds[3], nav.bounds[1], "Message covers the navigation bar")
        self.device.capture_screenshot("03_message")
        self.device.wait_until_gone(short_id="snackbar_text", timeout=10.0)

        # Android's own preview of the copied text covers the Items tab for some seconds
        deadline = time.monotonic() + 20
        while "ClipboardOverlay" in self.device.shell("dumpsys", "window", "windows", check=False):
            self.assertLess(time.monotonic(), deadline, "Android still shows the copied text")
            time.sleep(0.5)

        # Return to Items tab
        self.device.tap(short_id="nav_modern_items", timeout=10.0, description="Items tab")
        self.device.wait_for(text=ALPHA_TITLE, timeout=12.0)
        self._assert_no_fatal_crashes()

    # ------------------------------------------------------------------
    # Test 07: Dark mode theme switch smoke & screenshot capture
    # ------------------------------------------------------------------
    def test_07_dark_mode_theme_smoke(self) -> None:
        self.device.set_night_mode(True)
        time.sleep(1.5)
        self.device.wait_for(
            short_id="modern_recycler_view",
            timeout=15.0,
            description="ModernVaultActivity after Dark mode switch",
        )
        self.device.wait_for(text=ALPHA_TITLE, timeout=12.0)
        self.device.capture_screenshot("04_vault_items_dark")

        # Restore Light mode and verify app stays stable
        self.device.set_night_mode(False)
        time.sleep(1.5)
        self.device.wait_for(
            short_id="modern_recycler_view",
            timeout=15.0,
            description="ModernVaultActivity after restoring Light mode",
        )
        self._assert_no_fatal_crashes()

    # ------------------------------------------------------------------
    # Test 08: Lock vault clears access to entries
    # ------------------------------------------------------------------
    def test_08_lock_vault_clears_access(self) -> None:
        self.device.tap(short_id="btn_lock_vault", timeout=10.0, description="Lock Vault button")
        self.device.wait_until_gone(short_id="modern_recycler_view", timeout=15.0)

        nodes = self.device.dump_nodes()
        self.assertFalse(
            find_nodes(nodes, text=ALPHA_TITLE),
            "Vault entries must not remain visible after locking",
        )
        self.assertFalse(
            find_nodes(nodes, text=EDITED_TITLE),
            "Edited vault entries must not remain visible after locking",
        )

        # On emulators without a screen lock, QuickUnlock intentionally blocks password-based
        # QuickUnlock and shows QuickUnlock_buttonCloseDb. Tapping it closes the database
        # (App.Kp2a.Lock(false)) and exits the activity; relaunching must then require unlock.
        close_db_btns = find_nodes(nodes, short_id="QuickUnlock_buttonCloseDb")
        if close_db_btns:
            self.device.capture_screenshot("05_quick_unlock_blocked")
            self.device.tap_node(close_db_btns[0])
            self.device.wait_until_gone(short_id="QuickUnlock_buttonCloseDb", timeout=12.0)
            self.device.shell(
                "monkey",
                "-p",
                E2EConfig.package,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
                timeout=30.0,
            )
            self.device.wait_for(
                predicate=lambda n: n.short_id in ("password_edit", "start_open_file"),
                timeout=20.0,
                description="Locked screen (PasswordActivity or FileSelect) on relaunch after closing DB",
            )
            relaunch_nodes = self.device.dump_nodes()
            self.assertFalse(
                find_nodes(relaunch_nodes, short_id="modern_recycler_view"),
                "Vault must remain locked after closing database and relaunching app",
            )
            self.assertFalse(
                find_nodes(relaunch_nodes, text=ALPHA_TITLE),
                "Vault entries must not be visible after relaunching locked app",
            )
        else:
            # Either PasswordActivity or QuickUnlock form is shown
            self.assertTrue(
                find_nodes(nodes, short_id="password_edit")
                or find_nodes(nodes, short_id="QuickUnlock_password")
                or find_nodes(nodes, short_id="start_open_file"),
                f"Expected a locked screen after locking vault; visible:\n{self.device.summarize_screen(nodes)}",
            )

        self.device.capture_screenshot("06_locked_screen")
        self._assert_no_fatal_crashes()

    # ------------------------------------------------------------------
    # Test 09: Re-unlock closed vault from disk and verify edited entry persisted
    # ------------------------------------------------------------------
    def test_09_reunlock_verifies_disk_persistence(self) -> None:
        nodes = self.device.dump_nodes()
        if find_nodes(nodes, short_id="QuickUnlock_buttonLock"):
            # If QuickUnlock form is shown on a device with screen lock enabled, fully close DB first
            self.device.tap(
                short_id="QuickUnlock_buttonLock",
                timeout=8.0,
                description="Close database from QuickUnlock form",
            )
            self.device.wait_until_gone(short_id="QuickUnlock_buttonLock", timeout=12.0)
            self.device.shell(
                "monkey",
                "-p",
                E2EConfig.package,
                "-c",
                "android.intent.category.LAUNCHER",
                "1",
                timeout=30.0,
            )
            self.device.wait_for(
                predicate=lambda n: n.short_id in ("password_edit", "start_open_file"),
                timeout=20.0,
                description="Locked screen before re-unlocking from disk",
            )
            nodes = self.device.dump_nodes()

        if not find_nodes(nodes, short_id="password_edit"):
            # Reopen e2e_test_vault.kdbx from recent files if shown, else via System file picker
            recent = find_nodes(nodes, text_contains="e2e_test_vault.kdbx")
            if recent:
                self.device.tap_node(recent[0])
            else:
                self._open_fixture_via_system_file_picker()

        self._unlock_on_password_screen(FIXTURE_MASTER_PASSWORD, clear_first=True)
        self.device.wait_for(
            short_id="modern_recycler_view",
            timeout=30.0,
            description="ModernVaultActivity after re-unlocking vault from disk",
        )
        self.device.wait_for(
            text=EDITED_TITLE,
            timeout=15.0,
            description="Persisted Delta Edited Entry after re-unlocking .kdbx from disk",
        )
        self.device.tap(text=EDITED_TITLE, timeout=10.0, description="Open persisted Delta Edited Entry")
        toolbar_title = self.device.wait_for(
            short_id="detail_toolbar_title",
            timeout=12.0,
            description="Persisted entry detail toolbar title",
        )
        self.assertEqual(toolbar_title.text, EDITED_TITLE)
        self.device.wait_for(
            text=CREATED_USER,
            timeout=10.0,
            description="Persisted username dave@delta.example.test after re-unlocking from disk",
        )
        self.device.tap(short_id="btn_detail_back", timeout=10.0, description="Back from persisted entry")
        self.device.wait_for(short_id="modern_recycler_view", timeout=12.0)
        self._assert_no_fatal_crashes()

    # ------------------------------------------------------------------
    # Test 10: Two quick edits close immediately and survive an immediate lock + unlock
    # ------------------------------------------------------------------
    def test_10_non_blocking_save_immediate_lock_and_two_quick_edits(self) -> None:
        question = "Merge changes?"

        # Quick edit 1: rename Delta Edited Entry -> Delta Kept Entry
        self.device.tap(text=EDITED_TITLE, timeout=10.0, description="Open first entry for quick edit")
        self.device.tap(short_id="btn_detail_edit", timeout=12.0, description="Edit first entry")
        title = self.device.wait_for(short_id="modern_edit_title", timeout=12.0)
        self.device.enter_text(title, KEPT_TITLE, clear_first=True, hide_keyboard=True)
        self.device.tap(short_id="btn_edit_save", timeout=10.0, settle_s=0, description="Save first quick edit")
        self.device.wait_until_gone(short_id="modern_edit_title", timeout=6.0, poll_interval=0.1)

        # Immediately navigate back and start quick edit 2 without waiting for save/sync to finish
        nodes = self.device.dump_nodes()
        if find_nodes(nodes, short_id="btn_detail_back"):
            self.device.tap(short_id="btn_detail_back", timeout=8.0, description="Back to vault list")
        self.device.wait_for(short_id="modern_recycler_view", timeout=12.0)

        self.device.tap(text=BETA_TITLE, timeout=10.0, description="Open second entry for quick edit")
        self.device.tap(short_id="btn_detail_edit", timeout=12.0, description="Edit second entry")
        title2 = self.device.wait_for(short_id="modern_edit_title", timeout=12.0)
        self.device.enter_text(title2, SECOND_QUICK_TITLE, clear_first=True, hide_keyboard=True)

        # Another device replaces the vault file right before our second save + immediate lock
        other = self._replace_vault_like_another_device(E2EConfig.fixture_path)
        self.device.tap(short_id="btn_edit_save", timeout=10.0, settle_s=0, description="Save second quick edit")
        self.device.wait_until_gone(short_id="modern_edit_title", timeout=6.0, poll_interval=0.1)

        # Lock immediately while background save/sync may still be running: no merge prompt or entry
        # content may appear on the lock screen.
        self.device.shell("su", "0", "am", "broadcast", "-a", "keepass2android.keepasswm.lock_database_by_timeout")
        close_button = self.device.wait_for(short_id="QuickUnlock_buttonCloseDb", timeout=15.0)
        time.sleep(1.0)
        locked_nodes = self.device.dump_nodes()
        self.assertFalse(find_nodes(locked_nodes, text=question))
        self.assertFalse(find_nodes(locked_nodes, text=KEPT_TITLE))
        self.assertFalse(find_nodes(locked_nodes, text=SECOND_QUICK_TITLE))
        self.device.capture_screenshot("08_quick_lock_after_save")
        self.device.tap_node(close_button)
        self.device.wait_until_gone(short_id="QuickUnlock_buttonCloseDb", timeout=12.0)

        self._reopen_closed_vault(FIXTURE_MASTER_PASSWORD, question)

        # Wait for the vault list and verify both quick edits + remote entry survived and uploaded
        self.device.wait_for(short_id="modern_recycler_view", timeout=30.0)
        self.device.wait_for(text=KEPT_TITLE, timeout=40.0, description="First quick edit kept after immediate lock")
        self.device.wait_for(
            text=SECOND_QUICK_TITLE, timeout=20.0, description="Second quick edit kept after immediate lock"
        )
        self.device.wait_for(text=ALPHA_TITLE, timeout=10.0)
        self._wait_for_upload(other)
        self.device.capture_screenshot("09_edit_kept")
        self._assert_no_fatal_crashes()

    # ------------------------------------------------------------------
    # Test 11: Another device changed the master password; background sync asks for the new password
    # ------------------------------------------------------------------
    def test_11_save_after_password_change_on_another_device(self) -> None:
        dialog_title = "Different master password"
        self.device.tap(text=KEPT_TITLE, timeout=10.0, description="Open entry")
        self.device.tap(short_id="btn_detail_edit", timeout=12.0, description="Edit entry")
        title = self.device.wait_for(short_id="modern_edit_title", timeout=12.0)
        self.device.enter_text(title, LAST_TITLE, clear_first=True, hide_keyboard=True)

        other = self._replace_vault_like_another_device(
            E2EConfig.fixture_path.with_name("e2e_changed_password.kdbx")
        )
        self.device.tap(short_id="btn_edit_save", timeout=10.0, settle_s=0, description="Save entry")
        self.device.wait_until_gone(short_id="modern_edit_title", timeout=6.0, poll_interval=0.1)

        # With background sync ON by default, the edit is saved locally to cache and background
        # synchronization directly asks for the new password without a blocking "Merge changes?" dialog.
        self.device.wait_for(text=dialog_title, timeout=30.0)
        self.device.capture_screenshot("10_other_master_password")
        field = self.device.wait_for(
            predicate=lambda n: n.class_name == "android.widget.EditText" and "Password" in (n.hint, n.text),
            timeout=10.0,
            description="Password field of the dialog",
        )
        self.device.enter_text(field, CHANGED_MASTER_PASSWORD)
        self.device.tap(text="OK", timeout=10.0, description="OK")
        self._wait_for_upload(other)
        self.assertFalse(find_nodes(self.device.dump_nodes(), text=dialog_title))

        # The new password opens the database now, and nothing is missing
        self.device.shell("su", "0", "am", "broadcast", "-a", "keepass2android.keepasswm.lock_database_by_timeout")
        self.device.tap(short_id="QuickUnlock_buttonCloseDb", timeout=15.0, description="Close database")
        self.device.wait_until_gone(short_id="QuickUnlock_buttonCloseDb", timeout=12.0)
        self._reopen_closed_vault(CHANGED_MASTER_PASSWORD, dialog_title)
        self.device.wait_for(text=LAST_TITLE, timeout=40.0, description="Edit after the password change")
        self.device.wait_for(text=SECOND_QUICK_TITLE, timeout=15.0)
        self.device.wait_for(text=ALPHA_TITLE, timeout=10.0)
        self._assert_no_fatal_crashes()


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Run KeePassWM Android black-box E2E tests.")
    parser.add_argument("--apk", type=Path, default=None, help="Path to built APK to install.")
    parser.add_argument(
        "--package",
        default="io.github.wmdanor.keepasswm",
        help="Target Android package ID (default: io.github.wmdanor.keepasswm).",
    )
    parser.add_argument(
        "--fixture",
        type=Path,
        default=E2EConfig.fixture_path,
        help="Path to synthetic .kdbx fixture.",
    )
    parser.add_argument(
        "--serial",
        default="",
        help="ADB device serial (default: ANDROID_SERIAL or sole connected device).",
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=E2EConfig.artifacts_dir,
        help="Directory for captured screenshots, XML dumps, and logcat.",
    )
    parser.add_argument(
        "--skip-install",
        action="store_true",
        help="Skip `adb install` and run against an already-installed APK.",
    )
    parser.add_argument(
        "--allow-device-data-loss",
        action="store_true",
        help=(
            "Allow running destructive tests (pm clear / install) on a non-emulator physical "
            "device. WARNING: erases all data of the target KeePassWM package."
        ),
    )
    args, unittest_args = parser.parse_known_args(argv)

    E2EConfig.serial = args.serial or detect_adb_serial()
    E2EConfig.package = args.package
    E2EConfig.apk_path = args.apk
    E2EConfig.fixture_path = args.fixture
    E2EConfig.artifacts_dir = args.artifacts_dir
    E2EConfig.skip_install = args.skip_install
    E2EConfig.allow_device_data_loss = args.allow_device_data_loss

    print(
        f"Running KeePassWM Android E2E suite on {E2EConfig.serial} "
        f"(package={E2EConfig.package}, artifacts={E2EConfig.artifacts_dir})"
    )

    loader = unittest.TestLoader()
    suite = loader.loadTestsFromTestCase(KeePassWmAndroidE2ETests)
    runner = unittest.TextTestRunner(verbosity=2, failfast=True)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
