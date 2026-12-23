"""Offline unit tests for tests/e2e/adb_ui.py."""

from __future__ import annotations

import unittest

from adb_ui import (
    escape_for_adb_input_text,
    find_fatal_crashes,
    find_nodes,
    is_emulator_properties,
    parse_bounds,
    parse_hierarchy,
)

SAMPLE_XML = """UI hierchary dumped to: /data/local/tmp/uidump.xml
<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="io.github.wmdanor.keepasswm:id/main_content"
        class="android.widget.LinearLayout" package="io.github.wmdanor.keepasswm"
        content-desc="" checkable="false" checked="false" clickable="false"
        enabled="true" focusable="false" focused="false" scrollable="false"
        password="false" bounds="[0,0][1080,2400]">
    <node index="0" text="Alpha Login" resource-id="io.github.wmdanor.keepasswm:id/modern_entry_title"
          class="android.widget.TextView" package="io.github.wmdanor.keepasswm"
          content-desc="" checkable="false" checked="false" clickable="true"
          enabled="true" focusable="true" focused="false" scrollable="false"
          password="false" bounds="[48,300][1032,420]" />
    <node index="1" text="" resource-id="io.github.wmdanor.keepasswm:id/btn_lock_vault"
          class="android.widget.ImageButton" package="io.github.wmdanor.keepasswm"
          content-desc="Lock Vault" checkable="false" checked="false" clickable="true"
          enabled="true" focusable="true" focused="false" scrollable="false"
          password="false" bounds="[900,80][1000,180]" />
    <node index="2" text="" hint="Username" resource-id=""
          class="android.widget.EditText" package="io.github.wmdanor.keepasswm"
          content-desc="" checkable="false" checked="false" clickable="true"
          enabled="true" focusable="true" focused="false" scrollable="false"
          password="false" bounds="[48,450][1032,560]" />
  </node>
</hierarchy>
"""


class AdbUiTests(unittest.TestCase):
    def test_parse_bounds(self) -> None:
        self.assertEqual(parse_bounds("[48,300][1032,420]"), (48, 300, 1032, 420))
        self.assertEqual(parse_bounds("invalid"), (0, 0, 0, 0))

    def test_parse_hierarchy_and_find_nodes(self) -> None:
        nodes = parse_hierarchy(SAMPLE_XML)
        self.assertEqual(len(nodes), 4)

        alpha = find_nodes(nodes, text="Alpha Login")
        self.assertEqual(len(alpha), 1)
        self.assertEqual(alpha[0].short_id, "modern_entry_title")
        self.assertEqual(alpha[0].center, (540, 360))

        lock_btn = find_nodes(nodes, short_id="btn_lock_vault", content_desc="Lock Vault")
        self.assertEqual(len(lock_btn), 1)
        self.assertEqual(lock_btn[0].center, (950, 130))

        user_edit = find_nodes(nodes, class_name="android.widget.EditText", hint="Username")
        self.assertEqual(len(user_edit), 1)
        self.assertEqual(user_edit[0].center, (540, 505))

    def test_escape_for_adb_input_text(self) -> None:
        self.assertEqual(escape_for_adb_input_text("e2e-test-master-pass"), "e2e-test-master-pass")
        self.assertEqual(escape_for_adb_input_text("Alpha Login"), "Alpha%sLogin")
        self.assertEqual(escape_for_adb_input_text("Delta#Pass&1!"), "Delta\\#Pass\\&1\\!")

    def test_find_fatal_crashes(self) -> None:
        clean_log = "12-23 10:00:00.000 I/ActivityTaskManager: Displayed io.github.wmdanor.keepasswm/.KeePass\n"
        self.assertEqual(find_fatal_crashes(clean_log, "io.github.wmdanor.keepasswm"), [])

        crash_log = (
            "12-23 10:00:01.000 E/AndroidRuntime: FATAL EXCEPTION: main\n"
            "12-23 10:00:01.000 E/AndroidRuntime: Process: io.github.wmdanor.keepasswm, PID: 1234\n"
            "12-23 10:00:01.000 E/AndroidRuntime: java.lang.NullPointerException: boom\n"
        )
        findings = find_fatal_crashes(crash_log, "io.github.wmdanor.keepasswm")
        self.assertEqual(len(findings), 1)
        self.assertIn("NullPointerException", findings[0])

    def test_is_emulator_properties(self) -> None:
        self.assertTrue(is_emulator_properties("1\n", ""))
        self.assertTrue(is_emulator_properties("", "1\r\n"))
        self.assertTrue(is_emulator_properties("1", "1"))
        self.assertFalse(is_emulator_properties("0", "0"))
        self.assertFalse(is_emulator_properties("", ""))
        self.assertFalse(is_emulator_properties("false", ""))


if __name__ == "__main__":
    unittest.main()
