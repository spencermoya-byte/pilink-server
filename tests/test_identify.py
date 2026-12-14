"""Identify: ACT LED blink with exact restore, clamping, restart, errors, route."""
import ast
import os
import re
import subprocess
import threading
from pathlib import Path

import pytest

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
NAMES = {"IDENTIFY_DEFAULT_S", "IDENTIFY_MAX_S", "_identify_lock", "_identify", "_identify_seconds",
         "_identify_led_names", "_identify_remember", "_IDENTIFY_ACT_RE", "_IDENTIFY_SKIP", "_led_active_trigger", "_identify_restore_locked", "identify_stop",
         "identify_start", "IDENTIFY_SOFT_S", "_identify_stop_blinker", "_identify_blink_loop", "_identify_blink_on", "_identify_ensure_blinker", "_identify_restore_one", "_led_base", "_led_triggers", "_write_led_attr", "set_led"}


def _make_led(root, name, trigger="none [mmc0] timer", brightness="1", top="255"):
    d = root / name
    d.mkdir()
    (d / "trigger").write_text(trigger + "\n")
    (d / "brightness").write_text(brightness + "\n")
    (d / "max_brightness").write_text(top + "\n")
    return d


@pytest.fixture()
def mod(tmp_path):
    tree = ast.parse(SERVER.read_text())
    keep = [n for n in tree.body
            if (isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in NAMES)
            or (isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) in NAMES)]
    ns = {"os": os, "threading": threading, "re": re, "subprocess": subprocess, "LED_ROOT": str(tmp_path),
          "_perm_hint": lambda m: m}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(SERVER), "exec"), ns)  # noqa: S102
    ns["IDENTIFY_SOFT_S"] = 0.01
    yield ns
    ns["identify_stop"]()


def test_seconds_clamped(mod):
    f = mod["_identify_seconds"]
    assert f(None) == 10 and f("x") == 10 and f(True) == 10
    assert f(0) == 1 and f(-4) == 1 and f(500) == 30 and f(7) == 7


def test_blink_then_restore(mod, tmp_path):
    led = _make_led(tmp_path, "ACT", "none [mmc0] timer", "0")
    names, kind, secs = mod["identify_start"](5)
    assert (names, kind, secs) == (["ACT"], "activity", 5)
    assert (led / "trigger").read_text().strip() == "timer"
    (led / "trigger").write_text("none mmc0 [timer]\n")  # real sysfs keeps the full list
    mod["identify_stop"]()
    assert (led / "trigger").read_text().strip() == "mmc0"
    assert mod["_identify"]["leds"] == {} and mod["_identify"]["timer"] is None


def test_restore_none_brightness(mod, tmp_path):
    led = _make_led(tmp_path, "ACT", "[none] mmc0 timer", "1")
    mod["identify_start"](5)
    (led / "trigger").write_text("none mmc0 [timer]\n")
    mod["identify_stop"]()
    assert (led / "trigger").read_text().strip() == "none"
    assert (led / "brightness").read_text().strip() == "1"


def test_second_call_keeps_original(mod, tmp_path):
    led = _make_led(tmp_path, "ACT", "none [mmc0] timer", "0")
    mod["identify_start"](5)
    (led / "trigger").write_text("none mmc0 [timer]\n")  # what the kernel would now show
    mod["identify_start"](5)
    (led / "trigger").write_text("none mmc0 [timer]\n")
    mod["identify_stop"]()
    assert (led / "trigger").read_text().strip() == "mmc0"


def test_led0_fallback_and_missing(mod, tmp_path):
    with pytest.raises(FileNotFoundError):
        mod["identify_start"](5)
    _make_led(tmp_path, "input3::capslock")  # keyboard light is never a candidate
    with pytest.raises(FileNotFoundError):
        mod["identify_start"](5)
    _make_led(tmp_path, "led0")
    assert mod["identify_start"](5)[0] == ["led0"]


def test_lan_fallback_blinks_all_and_restores(mod, tmp_path):
    a = _make_led(tmp_path, "enp1s0-0::lan", "none [netdev] timer", "0")
    b = _make_led(tmp_path, "enp1s0-1::lan", "[none] netdev timer", "1")
    _make_led(tmp_path, "phy0-led", "none [phy0tpt] timer")
    names, kind, _ = mod["identify_start"](5)
    assert names == ["enp1s0-0::lan", "enp1s0-1::lan"] and kind == "network"
    mod["identify_start"](5)  # restart keeps the originals
    for d in (a, b):
        assert (d / "trigger").read_text().strip() == "timer"
        (d / "trigger").write_text("none netdev [timer]\n")
    mod["identify_stop"]()
    assert (a / "trigger").read_text().strip() == "netdev"
    assert (b / "trigger").read_text().strip() == "none"
    assert (b / "brightness").read_text().strip() == "1"


def test_phy_fallback_and_act_regex(mod, tmp_path):
    _make_led(tmp_path, "phy0-led", "none [phy0tpt] timer")
    _make_led(tmp_path, "tactile")  # 'act' inside a word must not match
    names, kind, _ = mod["identify_start"](5)
    assert (names, kind) == (["phy0-led"], "other")



def test_software_blink_without_timer_and_restore(mod, tmp_path):
    led = _make_led(tmp_path, "enp1s0-0::lan", "[none] netdev", "0")
    names, kind, _ = mod["identify_start"](5)
    assert names == ["enp1s0-0::lan"] and kind == "network"
    assert (led / "trigger").read_text().strip() == "none"
    seen = set()
    import time
    end = time.time() + 5
    while time.time() < end and len(seen) < 2:
        seen.add((led / "brightness").read_text().strip() or "0")
        time.sleep(0.003)
    assert seen == {"0", "255"}
    th = mod["_identify"]["thread"]
    mod["identify_start"](5)  # restart: same single blinker
    assert mod["_identify"]["thread"] is th
    (led / "trigger").write_text("[none] netdev\n")
    mod["identify_stop"]()
    assert not th.is_alive() and mod["_identify"]["soft"] == {}
    assert (led / "trigger").read_text().strip() == "none"
    assert (led / "brightness").read_text().strip() == "0"


def test_mixed_hardware_and_software(mod, tmp_path):
    hw = _make_led(tmp_path, "enp1s0-0::lan", "none [netdev] timer", "0")
    sw = _make_led(tmp_path, "enp1s0-1::lan", "[none] netdev", "1", "7")
    mod["identify_start"](5)
    assert (hw / "trigger").read_text().strip() == "timer"
    assert list(mod["_identify"]["soft"]) == ["enp1s0-1::lan"]
    (hw / "trigger").write_text("none netdev [timer]\n")
    (sw / "trigger").write_text("[none] netdev\n")
    mod["identify_stop"]()
    assert (hw / "trigger").read_text().strip() == "netdev"
    assert (sw / "trigger").read_text().strip() == "none"
    assert (sw / "brightness").read_text().strip() == "1"


def test_mid_setup_failure_restores(mod, tmp_path):
    ok = _make_led(tmp_path, "enp1s0-0::lan", "none [netdev] timer", "0")
    bad = _make_led(tmp_path, "enp1s0-1::lan", "[none] netdev", "0")
    (bad / "brightness").unlink()
    (bad / "brightness").mkdir()  # writes to it fail
    names, _, _ = mod["identify_start"](5)
    assert names == ["enp1s0-0::lan"]
    assert "enp1s0-1::lan" not in mod["_identify"]["leds"]
    assert (bad / "trigger").read_text().strip() == "none"
    (ok / "trigger").write_text("none netdev [timer]\n")
    mod["identify_stop"]()
    assert (ok / "trigger").read_text().strip() == "netdev"
    # only failing LED: error raised and nothing left running
    (ok / "trigger").write_text("none [netdev] timer\n")
    (ok / "brightness").unlink()
    (ok / "trigger").unlink()
    (ok / "trigger").mkdir()
    with pytest.raises(Exception):
        mod["identify_start"](5)
    assert mod["_identify"]["thread"] is None and mod["_identify"]["leds"] == {}


def test_route_registered():
    src = SERVER.read_text()
    assert "'identify': ('on_identify', False, True)" in src
    assert "def on_identify" in src
    # At least the version that added it (not equal: every later bump would break this).
    ver = re.search(r"^VERSION = '(\d+)\.(\d+)\.(\d+)'", src, re.M)
    assert ver and tuple(map(int, ver.groups())) >= (0, 3, 20)
