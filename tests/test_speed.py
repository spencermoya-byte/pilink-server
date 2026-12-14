"""Internet speed sample: due/skip rules, monthly cap, persistence, settings, route."""
import ast
import re
import json
import os
import random
import threading
import time
from pathlib import Path

import pytest

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
NAMES = {"SPEED_BYTES", "SPEED_PER_DAY", "SPEED_CAP_BYTES", "SPEED_MAX", "_is_num", "_speed_month",
         "_speed_clean", "_clean_plan_mbps", "SpeedStore", "_speed_sample", "speed_step",
         "_atomic_write_text"}
T0 = 1_700_000_000.0


@pytest.fixture()
def mod(tmp_path):
    tree = ast.parse(SERVER.read_text())
    keep = [n for n in tree.body
            if (isinstance(n, (ast.FunctionDef, ast.ClassDef)) and n.name in NAMES)
            or (isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) in NAMES)]
    ns = {"os": os, "json": json, "Path": Path, "time": time, "threading": threading,
          "random": random, "SPEED_FILE": tmp_path / "speed.json", "OUTAGE_TRACKER": None}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(SERVER), "exec"), ns)  # noqa: S102
    return ns


def ok_fetch():
    return {"bytes": 10_000_000, "seconds": 2.0}


def on(mod):
    """A store whose owner turned sampling on (new Pis start with it off)."""
    st = mod["SpeedStore"]()
    st.enabled = True
    return st


def run(mod, store, now, **kw):
    kw.setdefault("fetch", ok_fetch)
    kw.setdefault("outage", lambda: False)
    kw.setdefault("route", lambda: True)
    return mod["speed_step"](store, now=now, **kw)


def test_first_sample_waits_then_records_mbps(mod):
    st = on(mod)
    assert run(mod, st, T0) is None          # scheduled 60-600 s out
    s = run(mod, st, T0 + 700)
    assert s["mbps"] == 40.0 and s["bytes"] == 10_000_000
    assert st.next_due > T0 + 700 + 3600     # jittered gap of hours


def test_skips_outage_no_route_and_disabled(mod):
    st = on(mod)
    st.next_due = T0
    assert run(mod, st, T0, outage=lambda: True) is None
    assert run(mod, st, T0, route=lambda: False) is None
    st.configure(None, False)
    assert run(mod, st, T0) is None
    assert st.snapshot(T0)["samples"] == []


def test_failure_recorded_with_error(mod):
    st = on(mod)
    st.next_due = T0

    def boom():
        raise OSError("network down")
    s = run(mod, st, T0, fetch=boom)
    assert s["mbps"] is None and s["error"] == "network down" and s["bytes"] == 0


def test_monthly_cap_stops_sampling(mod):
    st = on(mod)
    st.samples = [{"ts": T0, "mbps": 10, "bytes": 995_000_000}]
    st.next_due = T0
    assert run(mod, st, T0 + 10) is None
    assert st.next_due > T0 + 3600
    assert len(st.snapshot(T0 + 10)["samples"]) == 1


def test_persist_cap_and_reload(mod):
    st = on(mod)
    for i in range(mod["SPEED_MAX"] + 5):
        st.add({"ts": T0 + i, "mbps": 1.0, "bytes": 1})
    st.configure(300, True)
    again = mod["SpeedStore"]()
    snap = again.snapshot(T0)
    assert len(snap["samples"]) == mod["SPEED_MAX"] and snap["plan_mbps"] == 300
    assert snap["enabled"] is True and snap["cap_bytes"] == mod["SPEED_CAP_BYTES"]
    assert oct(os.stat(again.path).st_mode & 0o777) in ("0o600", "0o644", "0o664")


def test_a_new_pi_does_not_sample_until_asked(mod):
    """The Internet screen is a dev-mode feature: a Pi whose owner can't see
    the switch must not spend data on speed samples behind their back."""
    st = mod["SpeedStore"]()
    assert st.enabled is False
    st.next_due = T0
    assert run(mod, st, T0 + 10) is None and st.samples == []


def test_a_pi_that_already_sampled_keeps_sampling(mod):
    mod["SPEED_FILE"].write_text(json.dumps({"samples": [{"ts": T0, "mbps": 50.0, "bytes": 1}],
                                             "plan_mbps": None}))
    assert mod["SpeedStore"]().enabled is True
    mod["SPEED_FILE"].write_text(json.dumps({"samples": [], "enabled": False}))
    assert mod["SpeedStore"]().enabled is False


def test_plan_validation(mod):
    clean = mod["_clean_plan_mbps"]
    assert clean(None) is None and clean("") is None and clean(250) == 250
    for bad in (0, -5, "fast", True, 1e9):
        with pytest.raises(ValueError):
            clean(bad)


def test_route_registered():
    src = SERVER.read_text()
    assert "'set_speed_settings': ('on_set_speed_settings', False, True)" in src
    assert "def on_set_speed_settings" in src
    # At least the version that added it (not equal: every later bump would break this).
    ver = re.search(r"^VERSION = '(\d+)\.(\d+)\.(\d+)'", src, re.M)
    assert ver and tuple(map(int, ver.groups())) >= (0, 3, 19)
