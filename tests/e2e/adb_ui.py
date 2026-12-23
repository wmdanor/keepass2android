"""Minimal stdlib-only Android ADB + UIAutomator black-box test helper.

Uses only the standard Android SDK `adb` CLI, the on-device `uiautomator`
hierarchy dumper, and Python's standard library (`subprocess`, `xml.etree.ElementTree`).
"""

from __future__ import annotations

import os
import re
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable, Optional

_BOUNDS_RE = re.compile(r"^\[(-?\d+),(-?\d+)\]\[(-?\d+),(-?\d+)\]$")

# Characters that `adb shell input text` needs escaped or substituted.
_INPUT_SHELL_SPECIAL = set("&|;<>()$`\\\"'*?[]#~=%!")


@dataclass(frozen=True)
class UiNode:
    """Single node from an Android UIAutomator hierarchy dump."""

    resource_id: str
    text: str
    hint: str
    content_desc: str
    class_name: str
    package: str
    bounds: tuple[int, int, int, int]
    clickable: bool
    checked: bool
    focused: bool
    scrollable: bool
    enabled: bool
    password: bool

    @property
    def short_id(self) -> str:
        """Returns the resource entry name after `:id/` (or full resource_id)."""
        if ":id/" in self.resource_id:
            return self.resource_id.split(":id/", 1)[1]
        return self.resource_id

    @property
    def center(self) -> tuple[int, int]:
        x1, y1, x2, y2 = self.bounds
        return ((x1 + x2) // 2, (y1 + y2) // 2)

    @property
    def area(self) -> int:
        x1, y1, x2, y2 = self.bounds
        return max(0, x2 - x1) * max(0, y2 - y1)


def parse_bounds(raw: str) -> tuple[int, int, int, int]:
    """Parses Android UIAutomator bounds like `[0,120][1080,240]`."""
    match = _BOUNDS_RE.match(raw.strip())
    if not match:
        return (0, 0, 0, 0)
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(match.group(3)),
        int(match.group(4)),
    )


def parse_hierarchy(xml_text: str) -> list[UiNode]:
    """Parses UIAutomator XML into a flat list of UiNode entries."""
    # `uiautomator dump` occasionally prefixes status text before `<?xml` or `<hierarchy`.
    start = xml_text.find("<?xml")
    if start < 0:
        start = xml_text.find("<hierarchy")
    if start < 0:
        raise ValueError(f"No XML hierarchy root found in dump ({len(xml_text)} chars)")
    cleaned = xml_text[start:].strip()
    root = ET.fromstring(cleaned)
    nodes: list[UiNode] = []
    for elem in root.iter("node"):
        attrib = elem.attrib
        nodes.append(
            UiNode(
                resource_id=attrib.get("resource-id", ""),
                text=attrib.get("text", ""),
                hint=attrib.get("hint", ""),
                content_desc=attrib.get("content-desc", ""),
                class_name=attrib.get("class", ""),
                package=attrib.get("package", ""),
                bounds=parse_bounds(attrib.get("bounds", "")),
                clickable=attrib.get("clickable") == "true",
                checked=attrib.get("checked") == "true",
                focused=attrib.get("focused") == "true",
                scrollable=attrib.get("scrollable") == "true",
                enabled=attrib.get("enabled", "true") == "true",
                password=attrib.get("password") == "true",
            )
        )
    return nodes


def escape_for_adb_input_text(value: str) -> str:
    """Escapes an ASCII string for `adb shell input text <arg>`.

    Spaces are encoded as `%s` (supported by Android `input text`).
    Shell metacharacters are backslash-escaped because `adb shell` runs `/system/bin/sh`.
    """
    out: list[str] = []
    for ch in value:
        if ch == " ":
            out.append("%s")
        elif ch in _INPUT_SHELL_SPECIAL:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def find_nodes(
    nodes: Iterable[UiNode],
    *,
    short_id: Optional[str] = None,
    resource_id: Optional[str] = None,
    text: Optional[str] = None,
    text_contains: Optional[str] = None,
    hint: Optional[str] = None,
    content_desc: Optional[str] = None,
    content_desc_contains: Optional[str] = None,
    class_name: Optional[str] = None,
    package: Optional[str] = None,
    clickable: Optional[bool] = None,
    predicate: Optional[Callable[[UiNode], bool]] = None,
) -> list[UiNode]:
    """Filters parsed UiNode instances matching all provided criteria."""
    matched: list[UiNode] = []
    for node in nodes:
        if short_id is not None and node.short_id != short_id:
            continue
        if resource_id is not None and node.resource_id != resource_id:
            continue
        if text is not None and node.text != text:
            continue
        if text_contains is not None and text_contains not in node.text:
            continue
        if hint is not None and node.hint != hint:
            continue
        if content_desc is not None and node.content_desc != content_desc:
            continue
        if content_desc_contains is not None and content_desc_contains not in node.content_desc:
            continue
        if class_name is not None and node.class_name != class_name:
            continue
        if package is not None and node.package != package:
            continue
        if clickable is not None and node.clickable != clickable:
            continue
        if predicate is not None and not predicate(node):
            continue
        matched.append(node)
    return matched


def is_emulator_properties(ro_kernel_qemu: str, ro_boot_qemu: str) -> bool:
    """Returns True when Android system properties indicate a QEMU emulator."""
    return ro_kernel_qemu.strip() == "1" or ro_boot_qemu.strip() == "1"


def find_fatal_crashes(logcat_text: str, package_name: str) -> list[str]:
    """Scans logcat text for fatal AndroidRuntime or Mono crashes belonging to `package_name`."""
    lines = logcat_text.splitlines()
    findings: list[str] = []
    for i, line in enumerate(lines):
        if "FATAL EXCEPTION" in line:
            window = "\n".join(lines[i : min(len(lines), i + 12)])
            if package_name in window or "keepass2android" in window:
                findings.append(window)
        elif "mono-rt" in line and ("Fatal" in line or "Unhandled Exception" in line or "SIGSEGV" in line):
            window = "\n".join(lines[i : min(len(lines), i + 8)])
            findings.append(window)
    return findings


class AdbUiDevice:
    """Black-box Android device driver backed by `adb` and `uiautomator2` (fallback: `adb shell uiautomator`)."""

    DUMP_REMOTE_PATH = "/data/local/tmp/kp2a_e2e_uidump.xml"

    def __init__(
        self,
        serial: Optional[str] = None,
        artifacts_dir: Optional[Path] = None,
        adb_bin: str = "adb",
    ) -> None:
        self.serial = serial
        self.artifacts_dir = artifacts_dir
        self.adb_bin = adb_bin
        self._u2_device: Optional[object] = None
        self._u2_checked: bool = False
        if self.artifacts_dir is not None:
            self.artifacts_dir.mkdir(parents=True, exist_ok=True)

    def _get_u2(self) -> Optional[object]:
        if self._u2_checked:
            return self._u2_device
        self._u2_checked = True
        try:
            import uiautomator2 as u2  # type: ignore[import-not-found]
        except ImportError:
            return None
        dev = u2.connect(self.serial) if self.serial else u2.connect()
        try:
            dev.settings["wait_timeout"] = 5.0
            # Disable waitForIdleTimeout so screens with a 1-second live TOTP countdown
            # never stall hierarchy dumps waiting for a 1000ms quiet window.
            dev.jsonrpc.setConfigurator({"waitForIdleTimeout": 0, "waitForSelectorTimeout": 0})
        except Exception:
            pass
        self._u2_device = dev
        return dev

    def _base_cmd(self) -> list[str]:
        cmd = [self.adb_bin]
        if self.serial:
            cmd.extend(["-s", self.serial])
        return cmd

    def adb(
        self,
        *args: str,
        check: bool = True,
        timeout: float = 30.0,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [*self._base_cmd(), *args],
            check=check,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def shell(
        self,
        *args: str,
        check: bool = True,
        timeout: float = 30.0,
    ) -> str:
        proc = self.adb("shell", *args, check=check, timeout=timeout)
        return proc.stdout

    def is_emulator(self) -> bool:
        """Returns True if the target ADB device reports QEMU emulator properties."""
        kernel_qemu = self.shell("getprop", "ro.kernel.qemu", check=False)
        boot_qemu = self.shell("getprop", "ro.boot.qemu", check=False)
        return is_emulator_properties(kernel_qemu, boot_qemu)

    def prepare_for_tests(self) -> None:
        """Disables animations, keeps screen awake, and dismisses keyguard."""
        self.adb("wait-for-device", timeout=60.0)
        for key in (
            "window_animation_scale",
            "transition_animation_scale",
            "animator_duration_scale",
        ):
            self.shell("settings", "put", "global", key, "0", check=False)
        self.shell("svc", "power", "stayon", "true", check=False)
        self.shell("wm", "dismiss-keyguard", check=False)
        self.shell("input", "keyevent", "KEYCODE_WAKEUP", check=False)
        # Warm up uiautomator2 server up front if installed.
        self._get_u2()

    def clear_logcat(self) -> None:
        self.adb("logcat", "-c", check=False)

    def read_logcat(self) -> str:
        proc = self.adb("logcat", "-d", "-v", "time", check=False, timeout=30.0)
        return proc.stdout

    def dump_xml(self, retries: int = 4) -> str:
        u2_dev = self._get_u2()
        if u2_dev is not None:
            last_exc: Optional[Exception] = None
            for attempt in range(retries):
                try:
                    xml_text = u2_dev.dump_hierarchy(compressed=False)  # type: ignore[attr-defined]
                    if xml_text and "<hierarchy" in xml_text:
                        return xml_text
                except Exception as exc:
                    last_exc = exc
                time.sleep(0.25 * (attempt + 1))
            raise RuntimeError(f"uiautomator2 dump_hierarchy failed after {retries} attempts: {last_exc}")

        last_err = ""
        for attempt in range(retries):
            self.shell("rm", "-f", self.DUMP_REMOTE_PATH, check=False)
            proc = self.adb(
                "shell",
                "uiautomator",
                "dump",
                self.DUMP_REMOTE_PATH,
                check=False,
                timeout=20.0,
            )
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            if (proc.returncode == 0 and "UI hierchary dumped to" in combined) or "UI hierarchy dumped to" in combined:
                xml_proc = self.adb("shell", "cat", self.DUMP_REMOTE_PATH, check=False, timeout=15.0)
                if xml_proc.returncode == 0 and "<hierarchy" in xml_proc.stdout:
                    return xml_proc.stdout
                last_err = f"cat failed (rc={xml_proc.returncode}): {xml_proc.stderr}"
            else:
                last_err = f"dump failed (rc={proc.returncode}): {combined.strip()}"
            time.sleep(0.4 * (attempt + 1))
        raise RuntimeError(f"uiautomator dump failed after {retries} attempts: {last_err}")

    def dump_nodes(self) -> list[UiNode]:
        return parse_hierarchy(self.dump_xml())

    def summarize_screen(self, nodes: Optional[list[UiNode]] = None) -> str:
        if nodes is None:
            try:
                nodes = self.dump_nodes()
            except Exception as exc:
                return f"<unable to dump screen: {exc}>"
        parts: list[str] = []
        for n in nodes:
            if n.text or n.hint or n.short_id or n.content_desc:
                label = []
                if n.short_id:
                    label.append(f"id={n.short_id}")
                if n.text:
                    label.append(f"text={n.text!r}")
                if n.hint:
                    label.append(f"hint={n.hint!r}")
                if n.content_desc:
                    label.append(f"desc={n.content_desc!r}")
                parts.append(" ".join(label))
        return "\n  ".join(parts[:60])

    def wait_for(
        self,
        *,
        timeout: float = 15.0,
        poll_interval: float = 0.4,
        short_id: Optional[str] = None,
        resource_id: Optional[str] = None,
        text: Optional[str] = None,
        text_contains: Optional[str] = None,
        content_desc: Optional[str] = None,
        content_desc_contains: Optional[str] = None,
        class_name: Optional[str] = None,
        package: Optional[str] = None,
        clickable: Optional[bool] = None,
        predicate: Optional[Callable[[UiNode], bool]] = None,
        description: Optional[str] = None,
    ) -> UiNode:
        deadline = time.monotonic() + timeout
        last_nodes: list[UiNode] = []
        while True:
            try:
                last_nodes = self.dump_nodes()
                matches = find_nodes(
                    last_nodes,
                    short_id=short_id,
                    resource_id=resource_id,
                    text=text,
                    text_contains=text_contains,
                    content_desc=content_desc,
                    content_desc_contains=content_desc_contains,
                    class_name=class_name,
                    package=package,
                    clickable=clickable,
                    predicate=predicate,
                )
                if matches:
                    return matches[0]
            except Exception:
                pass

            if time.monotonic() >= deadline:
                desc = description or (
                    f"short_id={short_id!r}, text={text!r}, text_contains={text_contains!r}, "
                    f"content_desc={content_desc!r}"
                )
                self.capture_debug_dump("timeout_failure")
                raise AssertionError(
                    f"Timed out after {timeout:.1f}s waiting for UI node ({desc}).\n"
                    f"Top activity: {self.top_activity()}\n"
                    f"Visible nodes:\n  {self.summarize_screen(last_nodes)}"
                )
            time.sleep(poll_interval)

    def wait_until_gone(
        self,
        *,
        timeout: float = 12.0,
        poll_interval: float = 0.4,
        short_id: Optional[str] = None,
        text: Optional[str] = None,
        text_contains: Optional[str] = None,
    ) -> None:
        deadline = time.monotonic() + timeout
        while True:
            try:
                nodes = self.dump_nodes()
                matches = find_nodes(
                    nodes,
                    short_id=short_id,
                    text=text,
                    text_contains=text_contains,
                )
                if not matches:
                    return
            except Exception:
                pass
            if time.monotonic() >= deadline:
                self.capture_debug_dump("wait_gone_failure")
                raise AssertionError(
                    f"Timed out after {timeout:.1f}s waiting for node to disappear "
                    f"(short_id={short_id!r}, text={text!r}, text_contains={text_contains!r})."
                )
            time.sleep(poll_interval)

    def tap_coords(self, x: int, y: int) -> None:
        u2_dev = self._get_u2()
        if u2_dev is not None:
            u2_dev.click(x, y)  # type: ignore[attr-defined]
            return
        self.shell("input", "tap", str(x), str(y))

    def tap_node(self, node: UiNode) -> None:
        x, y = node.center
        self.tap_coords(x, y)

    def tap(
        self,
        *,
        timeout: float = 15.0,
        settle_s: float = 0.35,
        short_id: Optional[str] = None,
        text: Optional[str] = None,
        text_contains: Optional[str] = None,
        content_desc: Optional[str] = None,
        content_desc_contains: Optional[str] = None,
        class_name: Optional[str] = None,
        clickable: Optional[bool] = None,
        predicate: Optional[Callable[[UiNode], bool]] = None,
        description: Optional[str] = None,
    ) -> UiNode:
        def _visible_predicate(n: UiNode) -> bool:
            if n.area <= 0:
                return False
            return predicate(n) if predicate is not None else True

        node = self.wait_for(
            timeout=timeout,
            short_id=short_id,
            text=text,
            text_contains=text_contains,
            content_desc=content_desc,
            content_desc_contains=content_desc_contains,
            class_name=class_name,
            clickable=clickable,
            predicate=_visible_predicate,
            description=description,
        )
        if settle_s > 0:
            time.sleep(settle_s)
        self.tap_node(node)
        return node

    def enter_text(
        self,
        node: UiNode,
        value: str,
        *,
        clear_first: bool = False,
        hide_keyboard: bool = False,
    ) -> None:
        """Focuses an EditText node, optionally clears existing text, and types `value`."""
        self.tap_node(node)
        time.sleep(0.25)
        if clear_first:
            # Select all via Ctrl+A (keycombination requires API 33+, fallback to repeated DEL)
            self.shell("input", "keycombination", "113", "29", check=False)
            self.shell("input", "keyevent", "KEYCODE_DEL", check=False)
            # Belt-and-suspenders: move to end and delete up to 40 chars if any remain
            self.shell("input", "keyevent", "KEYCODE_MOVE_END", check=False)
            for _ in range(4):
                self.shell(
                    "input",
                    "keyevent",
                    "KEYCODE_DEL",
                    "KEYCODE_DEL",
                    "KEYCODE_DEL",
                    "KEYCODE_DEL",
                    "KEYCODE_DEL",
                    "KEYCODE_DEL",
                    "KEYCODE_DEL",
                    "KEYCODE_DEL",
                    "KEYCODE_DEL",
                    "KEYCODE_DEL",
                    check=False,
                )
        if value:
            escaped = escape_for_adb_input_text(value)
            self.shell("input", "text", escaped)
        if hide_keyboard and self.is_ime_shown():
            time.sleep(0.15)
            self.press_back()
            time.sleep(0.2)

    def is_ime_shown(self) -> bool:
        out = self.shell("dumpsys", "input_method", check=False)
        return "mInputShown=true" in out

    def press_back(self) -> None:
        self.shell("input", "keyevent", "KEYCODE_BACK")

    def screen_size(self) -> tuple[int, int]:
        out = self.shell("wm", "size", check=False)
        match = re.search(r"(\d+)x(\d+)", out)
        if match:
            return (int(match.group(1)), int(match.group(2)))
        return (1080, 2400)

    def swipe_up(self) -> None:
        w, h = self.screen_size()
        x = w // 2
        self.shell("input", "swipe", str(x), str(int(h * 0.72)), str(x), str(int(h * 0.28)), "250")

    def scroll_to_find(
        self,
        *,
        max_swipes: int = 5,
        short_id: Optional[str] = None,
        text: Optional[str] = None,
        text_contains: Optional[str] = None,
    ) -> UiNode:
        for _ in range(max_swipes + 1):
            nodes = self.dump_nodes()
            matches = find_nodes(
                nodes,
                short_id=short_id,
                text=text,
                text_contains=text_contains,
            )
            if matches:
                return matches[0]
            self.swipe_up()
            time.sleep(0.35)
        self.capture_debug_dump("scroll_find_failure")
        raise AssertionError(
            f"Could not find node after {max_swipes} scrolls "
            f"(short_id={short_id!r}, text={text!r}, text_contains={text_contains!r})."
        )

    def top_activity(self) -> str:
        out = self.shell("dumpsys", "activity", "activities", check=False)
        for line in out.splitlines():
            if "topResumedActivity=" in line or "mResumedActivity:" in line:
                return line.strip()
        return "<unknown>"

    def set_night_mode(self, enabled: bool) -> None:
        self.shell("cmd", "uimode", "night", "yes" if enabled else "no", check=False)

    def capture_screenshot(self, name: str) -> Optional[Path]:
        if self.artifacts_dir is None:
            return None
        dest = self.artifacts_dir / f"{name}.png"
        # Emulator framebuffer screenshot captures even FLAG_SECURE windows for CI inspection;
        # fall back to `adb exec-out screencap -p` for non-emulator devices.
        emu_proc = self.adb("emu", "screenrecord", "screenshot", str(dest.resolve()), check=False, timeout=15.0)
        if emu_proc.returncode == 0 and dest.exists() and dest.stat().st_size > 0:
            return dest
        raw_proc = subprocess.run(
            [*self._base_cmd(), "exec-out", "screencap", "-p"],
            check=False,
            capture_output=True,
            timeout=15.0,
        )
        if raw_proc.returncode == 0 and raw_proc.stdout:
            dest.write_bytes(raw_proc.stdout)
            return dest
        return None

    def capture_debug_dump(self, name: str) -> None:
        if self.artifacts_dir is None:
            return
        try:
            xml_text = self.dump_xml(retries=2)
            (self.artifacts_dir / f"{name}.xml").write_text(xml_text, encoding="utf-8")
        except Exception:
            pass
        try:
            self.capture_screenshot(name)
        except Exception:
            pass
        try:
            (self.artifacts_dir / f"{name}_logcat.txt").write_text(
                self.read_logcat()[-65536:], encoding="utf-8"
            )
        except Exception:
            pass


def detect_adb_serial(adb_bin: str = "adb") -> str:
    """Returns ANDROID_SERIAL or the sole connected online ADB device serial."""
    env_serial = os.environ.get("ANDROID_SERIAL", "").strip()
    if env_serial:
        return env_serial
    proc = subprocess.run([adb_bin, "devices"], check=True, capture_output=True, text=True, timeout=15.0)
    online: list[str] = []
    for line in proc.stdout.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            online.append(parts[0])
    if not online:
        raise RuntimeError("No online ADB device or emulator detected (`adb devices` returned none).")
    if len(online) > 1:
        raise RuntimeError(
            f"Multiple ADB devices detected ({', '.join(online)}). Set ANDROID_SERIAL or pass --serial."
        )
    return online[0]
