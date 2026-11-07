"""pilink-doctor: pure escalation/disk logic, log rotation, and server sd_notify."""
import ast
import importlib.util
import json
import os
import socket
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("pilink_doctor", HERE / "pilink-doctor.py")
doc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(doc)


def load_sd_notify():
    tree = ast.parse((HERE / "pilink-server.py").read_text())
    keep = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "sd_notify"]
    ns = {"os": os, "socket": socket}
    exec(compile(ast.Module(body=keep, type_ignores=[]), "server", "exec"), ns)  # noqa: S102
    return ns["sd_notify"]


def test_sd_notify_noop_without_env():
    assert load_sd_notify()("READY=1", env={}) is False


def test_sd_notify_sends_to_socket(tmp_path):
    path = str(tmp_path / "n.sock")
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind(path)
    srv.settimeout(2)
    assert load_sd_notify()("READY=1", env={"NOTIFY_SOCKET": path}) is True
    assert srv.recv(64) == b"READY=1"
    srv.close()


def test_sd_notify_abstract_socket():
    name = "pilink-test-abstract"
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    srv.bind("\0" + name)
    srv.settimeout(2)
    assert load_sd_notify()("WATCHDOG=1", env={"NOTIFY_SOCKET": "@" + name}) is True
    assert srv.recv(64) == b"WATCHDOG=1"
    srv.close()


def test_sd_notify_bad_socket_is_silent(tmp_path):
    assert load_sd_notify()("READY=1", env={"NOTIFY_SOCKET": str(tmp_path / "none")}) is False


CFG = {"reboot_enabled": True}


def drive(fails, start=None, t0=1000.0, step=30.0, cfg=CFG):
    """Feed probe failures one per `step` seconds; return list of actions."""
    st, now, out = start or {}, t0, []
    for ok in fails:
        st, act = doc.step_probe(st, ok, now, cfg)
        out.append(act)
        now += step
    return out, st


def test_single_failure_does_nothing_then_restart_on_second():
    acts, _ = drive([False, False])
    assert acts == [None, "restart"]


def test_success_resets_fail_count():
    acts, _ = drive([False, True, False])
    assert acts == [None, None, None]


def test_reboot_after_more_than_three_restarts_in_window():
    acts, st = drive([False] * 10, t0=1e6)   # 60s between restarts -> 4 restarts within 15 min
    assert acts[1::2][:4] == ["restart"] * 4
    assert acts[9] == "reboot"
    assert st["last_reboot"] > 0 and st["restarts"] == []


def test_reboot_rate_limited_to_once_per_six_hours():
    st = {"restarts": [990.0] * 4, "last_reboot": 1000.0 - 3600}
    acts, _ = drive([False, False], start=st)
    assert acts[1] == "restart"   # reboot blocked, falls back to restart
    st = {"restarts": [990.0] * 4, "last_reboot": 1000.0 - 7 * 3600}
    acts, _ = drive([False, False], start=st)
    assert acts[1] == "reboot"


def test_reboot_disabled_by_config():
    st = {"restarts": [990.0] * 4, "last_reboot": 0}
    acts, _ = drive([False, False], start=st, cfg={"reboot_enabled": False})
    assert acts[1] == "restart"


def test_old_restarts_age_out_of_window():
    st = {"restarts": [0.0] * 4, "last_reboot": 0}
    acts, _ = drive([False, False], start=st, t0=5000.0)
    assert acts[1] == "restart"


def test_disk_action_selection():
    assert doc.choose_disk_action(50.0, 1000, 0) == []
    assert doc.choose_disk_action(9.9, 1000, 0) == ["vacuum_journal", "clean_pilink_files"]
    assert doc.choose_disk_action(9.9, 1000, 900) == []   # cooldown
    assert doc.choose_disk_action(10.0, 1000, 0) == []


def test_only_pilink_rotated_files_deletable():
    assert doc.is_pilink_rotated("events.jsonl.1")
    assert doc.is_pilink_rotated("pilink-upload.tmp")
    assert not doc.is_pilink_rotated("events.jsonl")
    assert not doc.is_pilink_rotated("config.json")
    assert not doc.is_pilink_rotated("thermostat.db")
    assert not doc.is_pilink_rotated("doctor_events.jsonl.1")


def test_log_rotation_caps_size_and_keeps_one_backup(tmp_path):
    p = tmp_path / "doctor_events.jsonl"
    for i in range(200):
        doc.append_event(p, {"ts": i, "check": "server", "result": "fail", "action": None}, cap=500)
    assert p.stat().st_size <= 500
    assert (tmp_path / "doctor_events.jsonl.1").stat().st_size <= 500
    assert not (tmp_path / "doctor_events.jsonl.2").exists()
    assert json.loads(p.read_text().splitlines()[-1])["ts"] == 199
    assert oct(p.stat().st_mode & 0o777) == "0o644"


def test_cleanup_leaves_symlinks_dirs_and_targets_alone(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_text("keep")
    d = tmp_path / "pl"
    d.mkdir()
    (d / "events.jsonl.1").write_text("old")
    (d / "events.jsonl.2").symlink_to(victim)
    (d / "errors.jsonl.3").mkdir()
    (d / "errors.jsonl.3" / "pilink-x.tmp").write_text("nested")
    (d / "config.json").write_text("{}")
    doc.remove_rotated(str(d))
    assert not (d / "events.jsonl.1").exists()
    assert (d / "events.jsonl.2").is_symlink() and victim.read_text() == "keep"
    assert (d / "errors.jsonl.3" / "pilink-x.tmp").exists()
    assert (d / "config.json").exists()


def make_doctor(tmp_path, run, cfg=None):
    st, lg = tmp_path / "state", tmp_path / "log"
    st.mkdir()
    lg.mkdir()
    cfgp = tmp_path / "doctor.json"
    if cfg is not None:
        cfgp.write_text(json.dumps(cfg))
    return doc.Doctor(st, lg, None, str(cfgp), run=run, clock=lambda: 5000.0), st, lg


def test_tick_restarts_via_mocked_systemctl(tmp_path, monkeypatch):
    calls = []

    def run(cmd, **kw):
        calls.append(cmd)
        return type("R", (), {"stdout": "inactive\n", "returncode": 0})()

    monkeypatch.setattr(doc, "port_open", lambda *a, **k: False)
    monkeypatch.setattr(doc, "info_checks", lambda: [])
    d, st, lg = make_doctor(tmp_path, run)   # missing config -> defaults
    d.tick()
    d.tick()
    assert ["systemctl", "restart", "pilink-server"] in calls
    assert ["systemctl", "reboot"] not in calls
    assert json.loads((st / "doctor_state.json").read_text())["restarts"] == [5000.0]
    assert oct((lg / "doctor_events.jsonl").stat().st_mode & 0o777) == "0o644"
