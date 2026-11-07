"""on_set_hostname: validates, then makes ONE sudo call to the root helper."""
import ast
import subprocess
import types
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
HELPER = "/usr/local/sbin/pilink-hostname"


def handler(run):
    tree = ast.parse(SERVER.read_text())
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef) and any(
        isinstance(f, ast.FunctionDef) and f.name == "on_set_hostname" for f in n.body))
    fn = next(f for f in cls.body if isinstance(f, ast.FunctionDef) and f.name == "on_set_hostname")
    import re
    ns = {"re": re, "subprocess": types.SimpleNamespace(run=run), "audit": lambda *a, **k: None,
          "_sync_name_to_hostname": lambda: None}
    exec(compile(ast.Module(body=[fn], type_ignores=[]), str(SERVER), "exec"), ns)  # noqa: S102
    sent = []
    self = types.SimpleNamespace(send=sent.append, addr=("1.2.3.4", 1))
    return (lambda m: ns["on_set_hostname"](self, m)), sent


def fake_run(calls, helper_rc=0, stderr=""):
    def run(cmd, **kw):
        calls.append(cmd)
        if cmd[:1] == ["hostname"]:
            return subprocess.CompletedProcess(cmd, 0, "old\n", "")
        return subprocess.CompletedProcess(cmd, helper_rc, "", stderr)
    return run


def test_valid_name_calls_only_the_helper():
    calls = []
    h, sent = handler(fake_run(calls))
    h({"hostname": "new-pi"})
    assert ["sudo", "-n", HELPER, "new-pi"] in calls
    assert [c for c in calls if c[0] == "sudo"] == [["sudo", "-n", HELPER, "new-pi"]]
    assert sent[0]["ok"] is True and sent[0]["hostname"] == "new-pi" and sent[0]["old"] == "old"


def test_invalid_names_never_reach_sudo():
    for bad in ["", "-x", "a;rm -rf /", "foo.bar", "a" * 64, "-a", "a-", "café"]:
        calls = []
        h, sent = handler(fake_run(calls))
        h({"hostname": bad})
        assert sent[0]["ok"] is False and not any(c[0] == "sudo" for c in calls)


def test_denied_sudo_points_at_fix_permissions():
    h, sent = handler(fake_run([], helper_rc=1, stderr="sudo: a password is required"))
    h({"hostname": "ok"})
    assert sent[0]["ok"] is False and "fix-permissions.sh" in sent[0]["error"]
