"""Server side of the IP address screen: when a reconnect counts as proof
that the Pi's new address works, and how helper failures are explained."""
import ast
import ipaddress
import json
import threading
import time
import types
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
TREE = ast.parse(SERVER.read_text())


def load(names, **g):
    nodes = [n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name in names]
    assert {n.name for n in nodes} == names
    ns = dict(g)
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SERVER), "exec"), ns)  # noqa: S102
    return ns


CONFIRM_FNS = {"_net_current", "_net_proves_change", "_net_confirm", "_net_maybe_confirm"}


def confirm_env(pending, helper_reply=None, settled=True):
    calls, sent = [], []
    ev = threading.Event()
    if settled:
        ev.set()
    reply = helper_reply or {"ok": True, "confirmed": True}
    ns = load(CONFIRM_FNS, ipaddress=ipaddress, time=time, threading=threading,
              _net_lock=threading.Lock(), _net_confirm_lock=threading.Lock(), _net_settled=ev,
              _net_pending=dict(pending), _net_last={},
              _net_helper=lambda req: calls.append(req) or dict(reply),
              broadcast=sent.append, print=lambda *a, **k: None)
    return ns, calls, sent


STATIC = {"method": "static", "address": "192.168.4.60", "iface": "eth0", "applied_at": 0}


def test_reaching_the_new_address_confirms():
    ns, calls, sent = confirm_env(STATIC)
    ns["_net_maybe_confirm"]("192.168.4.60")
    assert calls == [{"action": "confirm"}] and sent == [{"type": "network_confirmed"}]
    assert ns["_net_pending"] == {}


def test_reaching_the_old_address_does_not():
    ns, calls, _ = confirm_env(STATIC)
    ns["_net_maybe_confirm"]("192.168.4.51")
    assert calls == []                      # the timer will put the old settings back


def test_reaching_it_over_tailscale_counts():
    ns, calls, _ = confirm_env(STATIC)
    ns["_net_maybe_confirm"]("100.71.208.58")
    assert calls == [{"action": "confirm"}]


def test_any_reconnect_confirms_a_switch_to_automatic():
    ns, calls, _ = confirm_env({"method": "dhcp", "iface": "eth0", "applied_at": 0})
    ns["_net_maybe_confirm"]("192.168.4.77")
    assert calls == [{"action": "confirm"}]


def test_nothing_pending_does_nothing():
    ns, calls, _ = confirm_env({})
    ns["_net_maybe_confirm"]("192.168.4.60")
    assert calls == []


def test_a_client_that_got_in_mid_switch_is_judged_once_the_switch_is_done():
    """The phone can reconnect while the helper is still applying. That used to
    be missed entirely: the change was only registered after the helper
    returned, so the auth saw nothing pending and never confirmed."""
    ns, calls, sent = confirm_env({**STATIC, "applying": True}, settled=False)
    session = types.SimpleNamespace(authed=True)
    t = threading.Thread(target=ns["_net_maybe_confirm"], args=("192.168.4.60", session))
    t.start()
    time.sleep(0.05)
    assert calls == []                      # not while the switch is still under way
    ns["_net_pending"].update({"applying": False, "deadline": time.time() + 180})
    ns["_net_settled"].set()
    t.join(2)
    assert calls == [{"action": "confirm"}] and sent == [{"type": "network_confirmed"}]


def test_a_connection_that_died_during_the_switch_proves_nothing():
    ns, calls, _ = confirm_env(STATIC)
    ns["_net_maybe_confirm"]("192.168.4.60", types.SimpleNamespace(authed=False))
    assert calls == []


def test_a_second_confirm_is_not_mistaken_for_a_reverted_change():
    """App confirm + auto-confirm both arrive. The helper would answer the
    second with confirmed=false (nothing waiting) -- that must not be reported
    as 'the old settings are back'."""
    ns, calls, sent = confirm_env(STATIC)
    assert ns["_net_confirm"]("auto", "192.168.4.60")["ok"]
    assert ns["_net_confirm"]("app", "192.168.4.60") == {"ok": True, "already": True}
    assert calls == [{"action": "confirm"}]
    assert sent == [{"type": "network_confirmed"}]


def test_a_confirm_after_the_timer_ran_says_the_old_settings_are_back():
    ns, calls, sent = confirm_env(STATIC, helper_reply={"ok": True, "confirmed": False})
    ns["_net_confirm"]("app", "192.168.4.60")
    assert sent == [{"type": "network_reverted"}]
    assert ns["_net_last"]["outcome"] == "reverted"


def test_a_confirm_from_the_old_address_is_ignored():
    ns, calls, sent = confirm_env(STATIC)
    assert ns["_net_confirm"]("app", "192.168.4.51") == {"ok": True, "ignored": True}
    assert calls == [] and sent == []


def test_a_change_past_its_deadline_is_forgotten():
    ns, _, _ = confirm_env({**STATIC, "deadline": time.time() - 60})
    assert ns["_net_current"]() == {}
    assert ns["_net_pending"] == {} and ns["_net_last"]["outcome"] == "expired"


def test_a_late_confirm_after_a_failed_apply_hears_why():
    ns, calls, _ = confirm_env({})
    ns["_net_last"].update({"outcome": "failed", "error": "The Pi didn't take the new address."})
    r = ns["_net_confirm"]("app", "192.168.4.60")
    assert r == {"ok": False, "error": "The Pi didn't take the new address."} and calls == []


# ── on_set_network, run for real against a fake helper ─────────────────────

def method_of(cls, name):
    for n in TREE.body:
        if isinstance(n, ast.ClassDef) and n.name == cls:
            for m in n.body:
                if isinstance(m, ast.FunctionDef) and m.name == name:
                    return m
    raise AssertionError(f"{cls}.{name} not found")


class FakeHelper:
    """Just enough of pilink-network: one pending change, busy refusals, and
    the pending record the server can't see unless it asks."""
    def __init__(self, fail=None):
        self.pending, self.calls, self.fail = None, [], fail

    def __call__(self, req, **_):
        a = req["action"]
        self.calls.append(a)
        if a == "apply":
            if self.fail:
                return {"ok": False, "error": self.fail}
            if self.pending:
                return {"ok": False, "code": "busy", "error": "A network change is already waiting to be confirmed."}
            self.pending = {"spec": {k: req.get(k) for k in ("iface", "method", "address")},
                            "deadline": int(time.time()) + 180, "remaining": 180}
            return {"ok": True, "backend": "networkmanager", "confirmBy": self.pending["deadline"]}
        if a == "confirm":
            had, self.pending = self.pending is not None, None
            return {"ok": True, "confirmed": had}
        if a == "revert":
            had, self.pending = self.pending is not None, None
            return {"ok": True, "reverted": had}
        if a == "status":
            return {"ok": True, "backend": "networkmanager", "pending": self.pending, "config": None}
        raise AssertionError(a)


def session_env(helper, local_ip="192.168.4.88"):
    """The real network handlers and confirm logic, a fake root helper and a
    fake session."""
    sent, broadcasts = [], []
    ev = threading.Event()
    ev.set()
    g = dict(ipaddress=ipaddress, time=time, threading=threading,
             _net_lock=threading.Lock(), _net_confirm_lock=threading.Lock(), _net_settled=ev,
             _net_pending={}, _net_last={}, _net_helper=helper, NET_BUSY="busy-text",
             _net_info=lambda: {"interfaces": [{"addresses": [{"address": "192.168.4.88"}]}]},
             audit=lambda *a, **k: None, broadcast=broadcasts.append, print=lambda *a, **k: None,
             subprocess=types.SimpleNamespace(run=lambda *a, **k: types.SimpleNamespace(returncode=1)))
    nodes = [n for n in TREE.body if isinstance(n, ast.FunctionDef) and n.name in CONFIRM_FNS | {"_net_sync"}]
    handlers = ("on_set_network", "on_network_confirm", "on_network_revert", "on_get_network")
    nodes += [method_of("ClientSession", h) for h in handlers]
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(SERVER), "exec"), g)  # noqa: S102

    class Sess:
        authed = True
        addr = ("192.168.4.20", 50000)
        conn = types.SimpleNamespace(getsockname=lambda: (local_ip, 7788))
        def send(self, m): sent.append(m)
    sess = Sess()
    for h in handlers:
        setattr(sess, h, g[h].__get__(sess))
    return g, sess, sent, broadcasts


FIXED_SAME = {"type": "set_network", "iface": "eth0", "method": "static", "address": "192.168.4.88",
              "prefix": 22, "gateway": "192.168.4.1", "dns": ["192.168.4.1"]}
AUTO = {"type": "set_network", "iface": "eth0", "method": "dhcp"}


def test_keeping_the_same_address_fixed_is_confirmed_over_the_surviving_connection():
    """The bug: Fixed at the address the Pi already had. The connection rides
    out the blip, nothing reconnects, nothing confirms, and the timer reverts
    -- every time. Now every app is told network_pending once the switch is
    done, and its answer over the same connection is the confirm."""
    h = FakeHelper()
    g, sess, sent, broadcasts = session_env(h)
    sess.on_set_network(FIXED_SAME)
    assert [m["type"] for m in sent] == ["network_applying"]
    pending = [b for b in broadcasts if b["type"] == "network_pending"]
    assert pending and pending[0]["address"] == "192.168.4.88"   # to every app, not one socket
    assert g["_net_pending"]["applying"] is False

    sess.on_network_confirm()          # what the app now sends back over the same connection
    assert h.calls == ["apply", "confirm"]
    assert broadcasts[-1] == {"type": "network_confirmed"} and g["_net_pending"] == {}


def test_the_change_is_registered_before_the_helper_runs():
    seen = {}
    h = FakeHelper()
    def helper(req, **k):
        if req["action"] == "apply":
            seen["pending_during_apply"] = dict(g["_net_pending"])
            seen["settled_during_apply"] = g["_net_settled"].is_set()
        return h(req)
    g, sess, _, _ = session_env(helper)
    sess.on_set_network(FIXED_SAME)
    assert seen["pending_during_apply"]["applying"] is True
    assert seen["settled_during_apply"] is False
    assert g["_net_settled"].is_set()


def test_a_failed_apply_clears_the_change_and_says_why():
    g, sess, sent, broadcasts = session_env(FakeHelper(fail="nope"))
    sess.on_set_network(FIXED_SAME)
    assert sent[-1] == {"type": "network_error", "error": "nope"}
    assert g["_net_pending"] == {} and g["_net_settled"].is_set()
    assert not [b for b in broadcasts if b["type"] == "network_pending"]


def test_a_second_change_while_one_is_waiting_is_refused_with_a_code():
    g, sess, sent, _ = session_env(FakeHelper(), local_ip="192.168.4.51")
    sess.on_set_network(FIXED_SAME)
    sess.on_set_network(AUTO)
    assert sent[-1] == {"type": "network_error", "code": "busy", "error": "busy-text"}
    assert g["_net_pending"]["address"] == "192.168.4.88"      # the waiting change is untouched


def test_a_change_the_helper_already_undid_does_not_block_the_next_one():
    """We remembered a pending change the helper's timer had already reverted:
    that alone used to refuse every new change until our record expired."""
    h = FakeHelper()
    g, sess, sent, broadcasts = session_env(h, local_ip="192.168.4.51")
    sess.on_set_network(FIXED_SAME)
    h.pending = None                                           # the timer ran
    sess.on_set_network(AUTO)
    assert {"type": "network_reverted"} in broadcasts
    assert h.calls[-1] == "apply" and sent[-1]["type"] == "network_applying"


def test_a_change_only_the_helper_knows_about_is_reported_as_busy_and_taken_on():
    """Server restarted mid-change (a deploy does that): our record is empty,
    the helper's isn't. The app must hear 'busy' -- and be able to Undo."""
    h = FakeHelper()
    h.pending = {"spec": {"iface": "eth0", "method": "static", "address": "192.168.4.88"},
                 "deadline": int(time.time()) + 100, "remaining": 100}
    g, sess, sent, broadcasts = session_env(h, local_ip="192.168.4.51")
    sess.on_set_network(AUTO)
    assert sent[-1]["code"] == "busy"
    assert g["_net_pending"]["address"] == "192.168.4.88"      # adopted
    assert g["_net_last"] == {}                                # not recorded as a failed change
    sess.on_network_revert()                                   # and Undo works on it
    assert h.pending is None and broadcasts[-1] == {"type": "network_reverted"}


def test_opening_the_screen_adopts_a_change_and_this_connection_confirms_it():
    h = FakeHelper()
    h.pending = {"spec": {"iface": "eth0", "method": "static", "address": "192.168.4.88"},
                 "deadline": int(time.time()) + 100, "remaining": 100}
    g, sess, sent, broadcasts = session_env(h, local_ip="192.168.4.88")
    sess.on_get_network()
    info = next(m for m in sent if m["type"] == "network_info")["data"]
    assert info["helper"]["pending"]["remaining"] == 100       # the app shows it, with Undo
    for _ in range(50):
        if {"type": "network_confirmed"} in broadcasts:
            break
        time.sleep(0.02)
    assert {"type": "network_confirmed"} in broadcasts and h.pending is None


def test_opening_the_screen_after_the_timer_ran_clears_our_record():
    h = FakeHelper()
    g, sess, _, broadcasts = session_env(h, local_ip="192.168.4.51")
    sess.on_set_network(FIXED_SAME)
    h.pending = None
    sess.on_get_network()
    assert g["_net_pending"] == {} and {"type": "network_reverted"} in broadcasts


def test_undo_puts_the_old_settings_back_for_every_app():
    h = FakeHelper()
    g, sess, sent, broadcasts = session_env(h, local_ip="192.168.4.51")
    sess.on_set_network(FIXED_SAME)
    sess.on_network_revert()
    assert h.calls[-1] == "revert" and broadcasts[-1] == {"type": "network_reverted"}
    assert g["_net_pending"] == {}


def test_undo_with_nothing_waiting_says_so():
    g, sess, sent, broadcasts = session_env(FakeHelper())
    sess.on_network_revert()
    assert sent[-1] == {"type": "network_reverted", "nothing": True} and broadcasts == []


def helper_env(tmp_path, exists=True, stdout="", stderr=""):
    import os
    fake_os = types.SimpleNamespace(path=types.SimpleNamespace(exists=lambda p: exists),
                                    open=os.open, fdopen=os.fdopen, chmod=os.chmod, replace=os.replace,
                                    O_WRONLY=os.O_WRONLY, O_CREAT=os.O_CREAT, O_TRUNC=os.O_TRUNC)
    run = lambda argv, **k: types.SimpleNamespace(stdout=stdout, stderr=stderr, returncode=0)  # noqa: E731
    ns = load({"_net_helper"}, os=fake_os, json=json, threading=threading, _net_run_lock=threading.Lock(),
              NET_HELPER="/usr/local/sbin/pilink-network", NET_REQUEST=tmp_path / "network_request.json",
              subprocess=types.SimpleNamespace(run=run, TimeoutExpired=TimeoutError))
    return ns


def test_helper_missing_says_how_to_install_it(tmp_path):
    r = helper_env(tmp_path, exists=False)["_net_helper"]({"action": "status"})
    assert r["ok"] is False and r["missing"] and "fix-permissions" in r["error"]


def test_no_sudoers_rule_says_how_to_fix_it(tmp_path):
    r = helper_env(tmp_path, stderr="sudo: a password is required")["_net_helper"]({"action": "status"})
    assert r["missing"] and "fix-permissions" in r["error"]


def test_request_file_is_private_and_reply_is_parsed(tmp_path):
    ns = helper_env(tmp_path, stdout='{"ok": true, "backend": "netplan"}\n')
    assert ns["_net_helper"]({"action": "status"}) == {"ok": True, "backend": "netplan"}
    req = tmp_path / "network_request.json"
    assert json.loads(req.read_text()) == {"action": "status"}
    assert oct(req.stat().st_mode & 0o777) == "0o600"      # the helper refuses anything looser


def test_the_app_is_told_the_new_address_before_the_change():
    src = SERVER.read_text()
    body = src[src.index("    def on_set_network"):src.index("    def on_network_confirm")]
    assert body.index("'network_applying'") < body.index("_net_helper(req)")
