"""A terminal shell that outlives its connection.

TermSession and its registry are lifted from the real source (ast, like the
other tests) and drive a real bash on a real PTY: `cd` survives a drop, output
made while nobody is attached is replayed on reattach, and only the token the
shell was issued gets it back.
"""
import ast
import hmac
import os
import pty
import secrets
import select
import signal
import threading
import time
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
TREE = ast.parse(SERVER.read_text())
FUNCS = {"_spawn_shell", "_term_keep", "_term_claim", "_term_expired", "_term_reaper", "_sanitise_pty"}
CLASSES = {"TermSession", "StreamCoalescer"}
CONSTS = {"TERM_KEEP_SEC", "TERM_MAX_KEPT", "TERM_BACKLOG_CHARS", "_TERM_SESSIONS", "_TERM_LOCK", "_TERM_REAPER"}


def load():
    nodes = []
    for n in TREE.body:
        if isinstance(n, ast.FunctionDef) and n.name in FUNCS:
            nodes.append(n)
        elif isinstance(n, ast.ClassDef) and n.name in CLASSES:
            nodes.append(n)
        elif isinstance(n, ast.Assign) and any(getattr(t, "id", None) in CONSTS for t in n.targets):
            nodes.append(n)
        elif isinstance(n, ast.Assign) and any(getattr(t, "id", None) == "_DANGEROUS_OSC" for t in n.targets):
            nodes.append(n)
    g = dict(os=os, pty=pty, select=select, threading=threading, secrets=secrets, hmac=hmac,
             time=time, signal=signal, re=__import__("re"), audit=lambda *a, **k: None)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SERVER), "exec"), g)  # noqa: S102
    return g


class Client:
    def __init__(self):
        self.out = []
        self.lock = threading.Lock()

    def send(self, m):
        with self.lock:
            self.out.append(m)

    def text(self):
        with self.lock:
            return "".join(m["data"] for m in self.out if m["type"] == "terminal_output")


def wait_for(client, needle, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        if needle in client.text():
            return True
        time.sleep(0.05)
    return False


def test_cd_survives_a_dropped_connection():
    g = load()
    first = Client()
    sess = g["TermSession"](first, keep=True)
    g["_term_keep"](sess)
    try:
        sess.write("cd /tmp\n")
        sess.write("echo READY_$((40+2))\n")
        assert wait_for(first, "READY_42")
        sess.detach(first)
        assert sess.alive and sess.client is None

        # While nobody is attached, output goes to the backlog.
        sess.write("echo MISSED_$((1+1))\n")
        time.sleep(0.5)
        assert "MISSED_2" not in first.text()

        again = g["_term_claim"](sess.token)
        assert again is sess
        second = Client()
        sess.attach(second)
        assert wait_for(second, "MISSED_2")        # replayed
        sess.write("pwd\n")
        assert wait_for(second, "/tmp")            # the cd is still there
    finally:
        sess.kill()


def test_only_its_own_token_claims_a_shell():
    g = load()
    sess = g["TermSession"](Client(), keep=True)
    g["_term_keep"](sess)
    try:
        assert g["_term_claim"]("not-the-token") is None
        assert g["_term_claim"]("") is None
        assert g["_term_claim"](None) is None
        assert g["_term_claim"](sess.token) is sess
    finally:
        sess.kill()


def test_a_shell_not_kept_ends_with_its_connection():
    g = load()
    c = Client()
    sess = g["TermSession"](c, keep=False)
    assert sess.token is None
    sess.detach(c)
    end = time.time() + 5
    while sess.alive and time.time() < end:
        time.sleep(0.05)
    assert not sess.alive


def test_detach_from_an_older_connection_leaves_the_new_one_attached():
    g = load()
    old, new = Client(), Client()
    sess = g["TermSession"](old, keep=True)
    try:
        sess.attach(new)
        sess.detach(old)
        assert sess.client is new and sess.detached_at is None
    finally:
        sess.kill()


def test_kept_shells_expire_and_are_capped():
    g = load()
    made = []
    try:
        for _ in range(g["TERM_MAX_KEPT"] + 1):
            c = Client()
            s = g["TermSession"](c, keep=True)
            made.append(s)
            s.detach(c)
            g["_term_keep"](s)
        assert len(g["_TERM_SESSIONS"]) == g["TERM_MAX_KEPT"]
        late = time.time() + g["TERM_KEEP_SEC"] + 1
        gone = g["_term_expired"](late)
        assert len(gone) == g["TERM_MAX_KEPT"] and g["_TERM_SESSIONS"] == []
    finally:
        for s in made:
            s.kill()


def test_backlog_is_capped():
    g = load()
    g["TERM_BACKLOG_CHARS"] = 100
    c = Client()
    sess = g["TermSession"](c, keep=True)
    try:
        sess.detach(c)
        for _ in range(50):
            sess._emit("x" * 30)
        assert sess._backlog_len <= 100
        sess._emit("y" * 500)
        assert sess._backlog_len == 100
    finally:
        sess.kill()
