"""Tests for config backup/restore (config_export / config_import / undo).

Same technique as test_sentinel_setup.py: the real functions are lifted out of
pilink-server.py with `ast` and exec'd against a temp directory, so these test
the shipping code with no Pi.
"""
import ast
import copy
import json
import os
import re
import threading
import time
from pathlib import Path

import pytest

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
_TREE = ast.parse(SERVER.read_text())

NAMES = {
    "BACKUP_SCHEMA", "BACKUP_MAX_BYTES", "_BACKUP_SECTIONS", "_SCHED_BACKUP_KEYS",
    "_SCHED_TYPES", "_SCHED_CARRY", "_THRESHOLD_KEYS", "_AGENT_BOUNDS",
    "_backup_files", "_is_num", "_clean_thresholds", "_clean_agent_config",
    "_clean_schedule", "config_export", "_reject_unknown_keys", "config_validate",
    "_section_diff", "_resolve_commands", "_config_texts", "_atomic_write_text", "_write_config_files",
    "config_import", "config_import_undo", "ALLOWED_AGENT_KEYS", "DEFAULT_AGENT_CONFIG",
    "_UNIT_RE", "_valid_unit", "load_managed_units", "load_thresholds",
    "load_agent_config", "load_schedules", "_sched_lock", "VERSION",
}


def _load(tmp):
    wanted = [n for n in _TREE.body
              if (isinstance(n, ast.FunctionDef) and n.name in NAMES)
              or (isinstance(n, ast.Assign)
                  and any(getattr(t, "id", None) in NAMES for t in n.targets))]
    ns = {
        "json": json, "os": os, "re": re, "time": time, "threading": threading,
        "Path": Path,
        "SCHED_FILE": tmp / "schedules.json",
        "THRESHOLDS_FILE": tmp / "thresholds.json",
        "AGENT_CONFIG_FILE": tmp / "agent_config.json",
        "MANAGED_SVC_FILE": tmp / "managed_services.json",
        "BACKUP_SNAPSHOT_FILE": tmp / "config_import_snapshot.json",
        "_cron_valid": lambda e: len((e or "").split()) == 5,
        "_cron_next": lambda e, after: int(after) + 60,
    }
    exec(compile(ast.Module(body=wanted, type_ignores=[]), str(SERVER), "exec"), ns)
    return ns


@pytest.fixture
def S(tmp_path):
    ns = _load(tmp_path)
    ns["tmp"] = tmp_path
    return ns


def _seed(S):
    sched = [{"id": "a", "deviceId": "d", "label": "Nightly", "type": "custom",
              "cronExpression": "0 3 * * *", "humanReadable": "3am", "enabled": True,
              "nextRun": 5, "command": "echo SECRETCMD", "runLog": [{"at": 1, "ok": True}], "lastResult": {"at": 1}}]
    S["SCHED_FILE"].write_text(json.dumps(sched))
    S["THRESHOLDS_FILE"].write_text(json.dumps({"cpuWarnPct": 90, "tempWarnC": 75}))
    S["AGENT_CONFIG_FILE"].write_text(json.dumps(
        {"autoRestartEnabled": False, "escalationThreshold": 4, "secret_token": "x"}))
    S["MANAGED_SVC_FILE"].write_text(json.dumps({"units": ["foo.service"]}))


def _files(S):
    return {k: (S[k].read_text() if S[k].exists() else None)
            for k in ("SCHED_FILE", "THRESHOLDS_FILE", "AGENT_CONFIG_FILE",
                      "MANAGED_SVC_FILE", "BACKUP_SNAPSHOT_FILE")}


def test_export_has_only_allowlisted_keys(S):
    _seed(S)
    b = S["config_export"]()
    assert set(b) == {"schema", "server_version", "created", "data", "commandsIncluded"}
    assert b["schema"] == 1 and b["server_version"] == S["VERSION"]
    assert set(b["data"]) == {"schedules", "thresholds", "agent_config", "managed_services"}
    text = json.dumps(b).lower()
    for bad in ("secret", "token", "nonce", "verifiedat", "password", "auth", "pairing", "runlog", "nextrun"):
        assert bad not in text


def test_default_export_has_no_commands(S):
    _seed(S)
    b = S["config_export"]()
    assert b["commandsIncluded"] is False
    assert "SECRETCMD" not in json.dumps(b)
    assert all("command" not in s for s in b["data"]["schedules"])


def test_include_commands_round_trips(S):
    _seed(S)
    b = S["config_export"](True)
    assert b["commandsIncluded"] is True
    assert b["data"]["schedules"][0]["command"] == "echo SECRETCMD"
    S["config_import"](copy.deepcopy(b), dry_run=False)
    assert S["config_export"](True)["data"] == b["data"]


def test_restore_without_commands_keeps_existing_and_disables_new(S):
    _seed(S)
    b = S["config_export"]()
    b["data"]["schedules"].append({"id": "n", "type": "custom", "cronExpression": "* * * * *", "enabled": True})
    b["data"]["schedules"].append({"id": "p", "type": "custom", "cronExpression": "* * * * *",
                                   "scriptPath": "/x.sh", "enabled": True})
    dry = S["config_import"](copy.deepcopy(b), dry_run=True)
    assert dry["summary"]["schedules"]["disabledNoCommand"] == 1
    S["config_import"](b, dry_run=False)
    rows = {r["id"]: r for r in json.loads(S["SCHED_FILE"].read_text())}
    assert rows["a"]["command"] == "echo SECRETCMD" and rows["a"]["enabled"] is True
    assert rows["n"]["enabled"] is False and rows["p"]["enabled"] is True


def test_round_trip_is_identity(S):
    _seed(S)
    b = S["config_export"]()
    res = S["config_import"](copy.deepcopy(b), dry_run=False)
    assert res["ok"] and not res["dry_run"]
    assert all(v.get("added") == 0 and v["removed"] == 0 and v["changed"] == 0 for v in res["summary"].values())
    assert S["config_export"]()["data"] == b["data"]
    # Pi-owned history survives an import of the same schedule id.
    assert json.loads(S["SCHED_FILE"].read_text())[0]["runLog"] == [{"at": 1, "ok": True}]


def test_dry_run_writes_nothing_and_counts(S):
    _seed(S)
    b = S["config_export"]()
    b["data"]["thresholds"] = {"cpuWarnPct": 80}
    b["data"]["managed_services"] = []
    b["data"]["schedules"].append({"id": "b", "type": "custom", "cronExpression": "* * * * *"})
    before = _files(S)
    res = S["config_import"](b, dry_run=True)
    assert _files(S) == before
    assert res["summary"]["schedules"]["added"] == 1
    assert res["summary"]["thresholds"] == {"added": 0, "removed": 1, "changed": 1}
    assert res["summary"]["managed_services"]["removed"] == 1


@pytest.mark.parametrize("mutate", [
    lambda b: b.update(schema=2),
    lambda b: b.update(schema=True),
    lambda b: b["data"].update(sentinel={"x": 1}),
    lambda b: b["data"].update(thresholds={"cpuWarnPct": "high"}),
    lambda b: b["data"].update(thresholds={"cpuWarnPct": 5000}),
    lambda b: b["data"].update(thresholds={"pairing_key": 1}),
    lambda b: b["data"].update(agent_config={"escalationThreshold": 0}),
    lambda b: b["data"].update(managed_services=["rm -rf /"]),
    lambda b: b["data"]["schedules"][0].update(cronExpression="nope"),
    lambda b: b["data"]["schedules"].append(dict(b["data"]["schedules"][0])),
    lambda b: b["data"]["schedules"][0].update(label="x" * 300000),
    lambda b: b.update(data=[]),
])
def test_invalid_backup_rejected_and_nothing_written(S, mutate):
    _seed(S)
    b = S["config_export"]()
    mutate(b)
    before = _files(S)
    for dry in (True, False):
        with pytest.raises(ValueError):
            S["config_import"](b, dry_run=dry)
    assert _files(S) == before


def test_one_bad_section_blocks_the_good_ones(S):
    _seed(S)
    b = S["config_export"]()
    b["data"]["thresholds"] = {"cpuWarnPct": 10}
    b["data"]["managed_services"] = ["bad name"]
    before = _files(S)
    with pytest.raises(ValueError):
        S["config_import"](b, dry_run=False)
    assert _files(S) == before


def test_undo_restores_pre_import_state(S):
    _seed(S)
    before = _files(S)
    b = S["config_export"]()
    b["data"]["thresholds"] = {"cpuWarnPct": 10}
    b["data"]["managed_services"] = []
    S["config_import"](b, dry_run=False)
    assert json.loads(S["THRESHOLDS_FILE"].read_text()) == {"cpuWarnPct": 10}
    assert (S["BACKUP_SNAPSHOT_FILE"].stat().st_mode & 0o777) == 0o600
    assert S["config_import_undo"]()["ok"]
    after = _files(S)
    after.pop("BACKUP_SNAPSHOT_FILE"); before.pop("BACKUP_SNAPSHOT_FILE")
    assert after == before


def test_undo_removes_files_that_did_not_exist(S):
    b = {"schema": 1, "data": {"thresholds": {"tempWarnC": 70}}}
    S["config_import"](b, dry_run=False)
    assert S["THRESHOLDS_FILE"].exists()
    S["config_import_undo"]()
    assert not S["THRESHOLDS_FILE"].exists()


def test_undo_without_snapshot_errors(S):
    with pytest.raises(ValueError):
        S["config_import_undo"]()
