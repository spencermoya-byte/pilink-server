"""Package updates report what actually changed (Needed fixes #8, #9).

The handler used to send `changed: <the pre-run list>` on any exit 0, so the
app said "Updated" whether or not pip/apt changed a thing. These drive the real
on_run_update against a fake pip -- a script that keeps installed versions in a
JSON file and behaves like pip does when a package is pinned -- so they run in
CI with no network.
"""
import ast
import json
import os
import re
import stat
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
TREE = ast.parse(SERVER.read_text())
HELPERS = {"_pkg_key", "_valid_pkg_name", "_pip_installed", "_pip_hold_reason",
           "_apt_hold_reasons", "_last_meaningful", "_pip_outdated", "_parse_apt_upgradable"}

FAKE_PIP = r'''#!{python}
import json, sys, time
state_file = {state!r}
state = json.load(open(state_file))
args = sys.argv[1:]
if args[:1] == ["list"]:
    print(json.dumps([{{"name": n, "version": v}} for n, v in state["installed"].items()]))
    sys.exit(0)
if args[:1] == ["install"]:
    names = args[args.index("--") + 1:]
    print("Collecting packages", flush=True)
    time.sleep(1.0)                       # a quiet stretch, like a big download
    done = []
    for n in names:
        if n in state.get("pinned", {{}}):
            continue                      # resolver keeps it; pip says nothing
        state["installed"][n] = state["latest"][n]
        done.append(f"{{n}}-{{state['latest'][n]}}")
    for line in state.get("extra_lines", []):
        print(line)
    print("Successfully installed " + " ".join(done))
    json.dump(state, open(state_file, "w"))
    sys.exit(state.get("exit", 0))
sys.exit(2)
'''


def make_env(tmp_path, installed, latest, pinned=None, extra_lines=None, exit_code=0):
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"installed": installed, "latest": latest, "pinned": pinned or {},
                                 "extra_lines": extra_lines or [], "exit": exit_code}))
    pip = tmp_path / "pip"
    pip.write_text(FAKE_PIP.format(python=sys.executable, state=str(state)))
    pip.chmod(pip.stat().st_mode | stat.S_IEXEC)
    cls = next(n for n in TREE.body if isinstance(n, ast.ClassDef) and n.name == "ClientSession")
    meths = [n for n in cls.body if isinstance(n, ast.FunctionDef)
             and n.name in ("on_run_update", "_stream_update")]
    funcs = [n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name in HELPERS]
    exits = []
    fake_os = types.SimpleNamespace(path=os.path, environ=os.environ, _exit=exits.append)
    ns = dict(json=json, re=re, subprocess=subprocess, threading=threading, time=time,
              os=fake_os, _PIP_BIN=str(pip), audit=lambda *a, **k: None)
    exec(compile(ast.Module(body=funcs + meths, type_ignores=[]), str(SERVER), "exec"), ns)  # noqa: S102
    sent = []
    sess = types.SimpleNamespace(addr=("10.0.0.2", 1))
    sess.send = lambda m: sent.append((time.time(), m))
    sess._stream_update = types.MethodType(ns["_stream_update"], sess)
    run = lambda msg: ns["on_run_update"](sess, msg)  # noqa: E731
    return run, sent, exits, ns, state


def done_msg(sent):
    return next(m for _, m in sent if m["type"] == "update_done")


def test_something_is_said_immediately(tmp_path):
    run, sent, *_ = make_env(tmp_path, {"six": "1.15.0"}, {"six": "1.17.0"})
    t0 = time.time()
    run({"system": "pip", "packages": ["six"]})
    first_at, first = sent[0]
    assert first["type"] == "update_output" and first_at - t0 < 0.5


def test_reports_real_versions_and_restarts(tmp_path):
    run, sent, exits, *_ = make_env(tmp_path, {"six": "1.15.0"}, {"six": "1.17.0"})
    run({"system": "pip", "packages": ["six"]})
    d = done_msg(sent)
    assert d["ok"] and d["changed"] == [{"name": "six", "old": "1.15.0", "new": "1.17.0"}]
    assert d["kept"] == [] and d["restarting"] is True
    time.sleep(2)
    assert exits == [0]                                  # restarted to load it


def test_a_pinned_package_is_reported_kept_not_updated(tmp_path):
    run, sent, exits, *_ = make_env(
        tmp_path, {"urllib3": "1.26.5", "six": "1.15.0"}, {"urllib3": "2.8.0", "six": "1.17.0"},
        pinned={"urllib3": "requests"})
    run({"system": "pip", "packages": ["urllib3", "six"]})
    d = done_msg(sent)
    assert [c["name"] for c in d["changed"]] == ["six"]
    assert [k["name"] for k in d["kept"]] == ["urllib3"]
    assert d["kept"][0]["old"] == "1.26.5" and d["kept"][0]["reason"]


def test_nothing_changed_means_no_restart(tmp_path):
    run, sent, exits, *_ = make_env(tmp_path, {"urllib3": "1.26.5"}, {"urllib3": "2.8.0"},
                                    pinned={"urllib3": "requests"})
    run({"system": "pip", "packages": ["urllib3"]})
    d = done_msg(sent)
    assert d["changed"] == [] and d["restarting"] is False
    time.sleep(2)
    assert exits == []


def test_conflicts_pip_shrugs_off_are_passed_on(tmp_path):
    line = "requests 2.25.1 requires urllib3<1.27,>=1.21.1, but you have urllib3 2.8.0 which is incompatible."
    run, sent, *_ = make_env(tmp_path, {"urllib3": "1.26.5"}, {"urllib3": "2.8.0"}, extra_lines=[line])
    run({"system": "pip", "packages": ["urllib3"]})
    assert done_msg(sent)["conflicts"] == [line]


def test_output_flushes_on_a_timer_not_only_per_line(tmp_path):
    run, sent, *_ = make_env(tmp_path, {"six": "1.15.0"}, {"six": "1.17.0"})
    run({"system": "pip", "packages": ["six"]})
    collecting = next(t for t, m in sent if m["type"] == "update_output" and "Collecting" in m["line"])
    finished = next(t for t, m in sent if m["type"] == "update_done")
    # "Collecting" is followed by a one-second silence. Flushed on the timer it
    # goes out ~0.4s into that silence, ~0.6s before the end; flushed only when
    # the next line arrives (the old behaviour) it would land ~0.1s before.
    assert finished - collecting >= 0.4


def test_option_like_names_are_never_passed_to_pip(tmp_path):
    run, sent, _, ns, state = make_env(tmp_path, {"six": "1.15.0"}, {"six": "1.17.0"})
    run({"system": "pip", "packages": ["--index-url=http://evil", "six", "-r/etc/passwd"]})
    assert [c["name"] for c in done_msg(sent)["changed"]] == ["six"]
    assert not ns["_valid_pkg_name"]("-e") and ns["_valid_pkg_name"]("paho-mqtt")


def test_a_failed_run_says_why(tmp_path):
    run, sent, *_ = make_env(tmp_path, {"six": "1.15.0"}, {"six": "1.17.0"},
                             extra_lines=["ERROR: Could not install packages due to an OSError"], exit_code=1)
    run({"system": "pip", "packages": ["six"]})
    d = done_msg(sent)
    assert d["ok"] is False and d["restarting"] is False and d["error"]


def test_apt_kept_back_and_phased_reasons():
    ns = {}
    exec(compile(ast.Module(body=[n for n in TREE.body if isinstance(n, ast.FunctionDef)
                                  and n.name == "_apt_hold_reasons"], type_ignores=[]), "s", "exec"), ns)
    log = ["Reading package lists...",
           "The following packages have been kept back:",
           "  linux-image-rpi-2712 linux-headers-rpi-2712",
           "The following upgrades have been deferred due to phasing:",
           "  libsystemd0",
           "0 upgraded, 0 newly installed, 0 to remove and 3 not upgraded."]
    r = ns["_apt_hold_reasons"](log)
    assert "full-upgrade" in r["linux-image-rpi-2712"] and "full-upgrade" in r["linux-headers-rpi-2712"]
    assert "gradually" in r["libsystemd0"]
    assert "0" not in r
