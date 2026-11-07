"""Internet outage log: probe state machine, prune/cap, restart, alert text, route."""
import ast
import asyncio
import json
import os
import threading
import time
from pathlib import Path

import pytest

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
NAMES = {"OUTAGE_INTERVAL", "OUTAGE_PROBE_TIMEOUT", "OUTAGE_TARGETS", "OUTAGE_DOWN_AFTER",
         "OUTAGE_KEEP_SECS", "OUTAGE_MAX", "_is_num", "_outage_clean", "OutageTracker",
         "_has_default_route", "_fmt_outage_secs", "_outage_message", "outage_step",
         "_atomic_write_text"}


@pytest.fixture()
def mod(tmp_path):
    tree = ast.parse(SERVER.read_text())
    keep = [n for n in tree.body
            if (isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name in NAMES)
            or (isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) in NAMES)]
    ns = {"os": os, "json": json, "Path": Path, "time": time, "threading": threading,
          "asyncio": asyncio, "OUTAGE_FILE": tmp_path / "outages.json"}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(SERVER), "exec"), ns)  # noqa: S102
    return ns


def feed(tr, results, t0=1000.0, step=30):
    ended = []
    for i, up in enumerate(results):
        e = tr.observe(up, t0 + i * step)
        if e:
            ended.append(e)
    return ended


def test_single_failed_probe_is_not_an_outage(mod):
    tr = mod["OutageTracker"]()
    assert feed(tr, [True, False, True, True]) == []
    assert tr.snapshot()["current"] == {"down": False}
    assert tr.outages == []


def test_two_failures_open_and_recovery_closes(mod):
    tr = mod["OutageTracker"]()
    assert feed(tr, [True, False]) == []
    assert tr.snapshot()["current"] == {"down": False}
    feed(tr, [False], t0=1060)
    assert tr.snapshot()["current"] == {"down": True, "since": 1030.0}
    ended = feed(tr, [False, True], t0=1090)
    assert ended == [{"start": 1030.0, "end": 1120.0, "seconds": 90}]
    assert tr.snapshot()["current"] == {"down": False}


def test_prune_old_and_cap(mod, monkeypatch):
    tr = mod["OutageTracker"]()
    now = time.time()
    tr.outages = [{"start": now - 200 * 86400, "end": now - 199 * 86400, "seconds": 86400}]
    tr._close(now - 10, now, now)
    assert len(tr.outages) == 1 and tr.outages[0]["end"] == now
    mod["OUTAGE_MAX"] = 3
    for i in range(5):
        tr._close(now - 10 + i, now - 5 + i, now)
    assert len(tr.outages) == 3
    assert tr.outages[-1]["start"] == now - 6


def test_restart_with_open_outage_closes_at_last_seen_down(mod):
    tr = mod["OutageTracker"]()
    now = time.time()
    feed(tr, [False, False, False], t0=now - 3600)
    assert tr.open is not None
    tr2 = mod["OutageTracker"]()  # server restarted
    assert tr2.open is None
    assert len(tr2.outages) == 1
    assert tr2.outages[0]["start"] == now - 3600 and tr2.outages[0]["end"] == now - 3540
    assert oct(os.stat(tr2.path).st_mode & 0o777) == "0o600"


def test_corrupt_file_is_ignored(mod, tmp_path):
    (tmp_path / "outages.json").write_text("{nope")
    assert mod["OutageTracker"]().outages == []


def test_link_lost_ends_open_outage_and_resets(mod):
    tr = mod["OutageTracker"]()
    feed(tr, [False, False])
    e = tr.link_lost(1100)
    assert e["seconds"] == 100 and tr.snapshot()["probing"] is False
    feed(tr, [False], t0=1200)  # counter was reset: one fail is not an outage
    assert tr.open is None


def test_outage_step_probe_route_and_alert(mod):
    tr = mod["OutageTracker"]()
    got = []

    async def down():
        return False

    async def up():
        return True

    async def run():
        for i, p in enumerate([down, down, up]):
            await mod["outage_step"](tr, probe=p, route=lambda: True, now=1000 + i * 30, notify=got.append)
        await mod["outage_step"](tr, probe=down, route=lambda: False, now=2000, notify=got.append)

    asyncio.run(run())
    assert [g["seconds"] for g in got] == [60]


def test_message_and_formatting(mod):
    f = mod["_fmt_outage_secs"]
    assert (f(45), f(252), f(3900)) == ("45s", "4m 12s", "1h 5m")
    msg = mod["_outage_message"]({"start": 1000, "end": 1252, "seconds": 252})
    assert msg.startswith("Internet was down 4m 12s (")


def test_default_route_parse(mod, tmp_path):
    p = tmp_path / "route"
    hdr = "Iface\tDestination\tGateway\tFlags\n"
    p.write_text(hdr + "eth0\t0000A8C0\t00000000\t0001\n")
    assert mod["_has_default_route"](str(p)) is False
    p.write_text(hdr + "eth0\t00000000\t0100A8C0\t0003\n")
    assert mod["_has_default_route"](str(p)) is True


def test_route_registered():
    src = SERVER.read_text()
    assert "'get_outages': ('on_get_outages', False, True)" in src
    assert "def on_get_outages" in src
