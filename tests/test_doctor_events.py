"""read_doctor_events: tail read, field filtering, clamp, malformed lines."""
import ast
import json
import os
from pathlib import Path

import pytest

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
NAMES = {"DOCTOR_EVENTS_FILE", "DOCTOR_TAIL_BYTES", "DOCTOR_FIELD_CAP", "DOCTOR_FIELDS",
         "_doctor_clean", "read_doctor_events"}


@pytest.fixture(scope="module")
def mod():
    tree = ast.parse(SERVER.read_text())
    keep = []
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name in NAMES:
            keep.append(n)
        elif isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) in NAMES:
            keep.append(n)
    ns = {"os": os, "json": json, "Path": Path}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(SERVER), "exec"), ns)  # noqa: S102
    return ns


def write(tmp_path, lines):
    p = tmp_path / "e.jsonl"
    p.write_text("\n".join(lines) + "\n")
    return p


def ev(i, **kw):
    return json.dumps({"ts": i, "check": "probe", "result": "ok", **kw})


def test_missing_file_and_dir(mod, tmp_path):
    r = mod["read_doctor_events"](50, tmp_path / "nope" / "x.jsonl")
    assert r == {"installed": False, "events": []}


def test_newest_first_and_malformed_skipped(mod, tmp_path):
    p = write(tmp_path, [ev(1), "not json", "[1,2]", "42", ev(2), '{"ts": 3, "che'])
    r = mod["read_doctor_events"](50, p)
    assert r["installed"] is True
    assert [e["ts"] for e in r["events"]] == [2, 1]
    assert "truncated" not in r


def test_field_filtering_and_cap(mod, tmp_path):
    p = write(tmp_path, [ev(1, action="restart", detail="x" * 900, secret="s", result_x=1)])
    e = mod["read_doctor_events"](50, p)["events"][0]
    assert set(e) == {"ts", "check", "result", "action", "detail"}
    assert len(e["detail"]) == 500


def test_non_string_fields_dropped(mod, tmp_path):
    p = write(tmp_path, [json.dumps({"ts": "bad", "check": {"a": 1}, "result": "ok"})])
    assert mod["read_doctor_events"](50, p)["events"] == [{"result": "ok"}]


@pytest.mark.parametrize("limit,expect", [(0, 1), (-5, 1), (5, 5), (9999, 200), ("x", 50), (None, 50)])
def test_limit_clamp(mod, tmp_path, limit, expect):
    p = write(tmp_path, [ev(i) for i in range(300)])
    r = mod["read_doctor_events"](limit, p)
    assert len(r["events"]) == expect
    assert r["events"][0]["ts"] == 299
    assert r["truncated"] is True


def test_tail_cap_skips_partial_first_line(mod, tmp_path):
    p = write(tmp_path, [ev(i) for i in range(100)])
    r = mod["read_doctor_events"](200, p, tail_bytes=300)
    assert r["truncated"] is True
    ts = [e["ts"] for e in r["events"]]
    assert ts[0] == 99 and len(ts) < 100
    assert ts == sorted(ts, reverse=True)
    assert all(isinstance(t, int) for t in ts)


def test_directory_path_is_io_error(mod, tmp_path):
    with pytest.raises(OSError):
        mod["read_doctor_events"](5, tmp_path)
