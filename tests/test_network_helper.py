"""pilink-network: the root helper that sets a fixed or automatic IP.

It is the privilege boundary (reachable through sudo with no arguments), so
these check what it refuses as much as what it does, plus the one property
that matters most on a remote machine: a change that can't be confirmed puts
the old settings back.

netplan output is checked by the REAL netplan parser when it's installed
(`netplan generate --root-dir`), so the YAML is proven, not eyeballed.
"""
import importlib.util
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

HELPER = Path(__file__).resolve().parent.parent / "pilink-network.py"


@pytest.fixture
def net(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("pilink_network", HELPER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    monkeypatch.setattr(mod, "STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setattr(mod, "PENDING", str(tmp_path / "state" / "pending.json"))
    real_isdir = os.path.isdir
    monkeypatch.setattr(mod.os.path, "isdir",
                        lambda p: True if p in ("/sys/class/net/eth0", "/sys/class/net/wlan0") else real_isdir(p))
    monkeypatch.delenv("SUDO_USER", raising=False)
    return mod


GOOD = {"iface": "eth0", "method": "static", "address": "192.168.4.60", "prefix": 22,
        "gateway": "192.168.4.1", "dns": ["192.168.4.1"]}


# ── validation ──────────────────────────────────────────────────────────────

def test_validate_accepts_a_normal_home_network(net):
    assert net.validate(GOOD) == GOOD
    assert net.validate({"iface": "eth0", "method": "dhcp"}) == {"iface": "eth0", "method": "dhcp"}


def test_dns_defaults_to_the_router(net):
    assert net.validate({**GOOD, "dns": []})["dns"] == ["192.168.4.1"]


@pytest.mark.parametrize("change,why", [
    ({"iface": "lo"}, "interface"),
    ({"iface": "eth0; rm -rf /"}, "interface"),
    ({"iface": "wwan9"}, "no interface"),
    ({"method": "bridge"}, "automatic or fixed"),
    ({"address": "8.8.8.8"}, "not a home-network"),
    ({"address": "192.168.4.0"}, "reserved"),
    ({"address": "192.168.7.255"}, "reserved"),
    ({"gateway": "10.0.0.1"}, "not on the same network"),
    ({"gateway": "192.168.4.60"}, "share an address"),
    ({"prefix": 31}, "/8 to /30"),
    ({"prefix": "abc"}, "IPv4"),
    ({"address": "192.168.4.60\nevil"}, "IPv4"),
    ({"dns": ["1.1.1.1", "8.8.8.8", "9.9.9.9", "1.0.0.1"]}, "one to three"),
    ({"dns": ["not-an-ip"]}, "IPv4"),
])
def test_validate_refuses(net, change, why):
    with pytest.raises(net.Refused, match=why):
        net.validate({**GOOD, **change})


# ── netplan (dev-pi / Ubuntu Server) ────────────────────────────────────────

CLOUD_INIT = """network:
  version: 2
  ethernets:
    eth0:
      dhcp4: true
      optional: true
  wifis:
    wlan0:
      dhcp4: true
      optional: true
      access-points:
        "HomeWifi":
          password: "hunter22hunter22"
"""


def _netplan_generate(root):
    subprocess.run(["netplan", "generate", "--root-dir", str(root)], capture_output=True, timeout=60)
    return {p.name: p.read_text() for p in (root / "run" / "systemd" / "network").glob("*.network")}


needs_netplan = pytest.mark.skipif(shutil.which("netplan") is None, reason="netplan not installed")


@needs_netplan
@pytest.mark.parametrize("iface,wireless", [("eth0", False), ("wlan0", True)])
def test_netplan_override_is_accepted_by_netplan_itself(net, tmp_path, monkeypatch, iface, wireless):
    monkeypatch.setattr(net, "is_wireless", lambda i: wireless)
    root = tmp_path / "root"
    (root / "etc" / "netplan").mkdir(parents=True)
    (root / "etc/netplan/50-cloud-init.yaml").write_text(CLOUD_INIT)
    (root / "etc/netplan/90-pilink.yaml").write_text(net.Netplan.render({**GOOD, "iface": iface}))
    for f in (root / "etc/netplan").iterdir():
        f.chmod(0o600)
    out = _netplan_generate(root)[f"10-netplan-{iface}.network"]
    assert "Address=192.168.4.60/22" in out and "Gateway=192.168.4.1" in out
    assert "DNS=192.168.4.1" in out and "DHCP=" not in out          # DHCP really off
    if wireless:
        # The Wi-Fi network and password still come from the base file.
        assert "HomeWifi" in (root / "run/netplan/wpa-wlan0.conf").read_text()


@needs_netplan
def test_netplan_refuses_to_stack_on_a_hand_set_address(net, tmp_path, monkeypatch):
    d = tmp_path / "etc-netplan"
    d.mkdir()
    (d / "50-base.yaml").write_text("network:\n  version: 2\n  ethernets:\n    eth0:\n"
                                    "      addresses: [192.168.4.10/22]\n")
    (d / "50-base.yaml").chmod(0o600)
    monkeypatch.setattr(net, "NETPLAN_DIR", str(d))
    monkeypatch.setattr(net, "NETPLAN_FILE", str(d / "90-pilink.yaml"))
    monkeypatch.setattr(net, "is_wireless", lambda i: False)
    assert net.Netplan()._base_has_static("eth0") is True
    (d / "50-base.yaml").write_text(CLOUD_INIT)
    assert net.Netplan()._base_has_static("eth0") is False
    # ...and our own file never counts as "the base".
    (d / "90-pilink.yaml").write_text(net.Netplan.render(GOOD))
    (d / "90-pilink.yaml").chmod(0o600)
    assert net.Netplan()._base_has_static("eth0") is False


# ── dhcpcd (older Raspberry Pi OS) ──────────────────────────────────────────

DHCPCD = "hostname\nclientid\npersistent\noption rapid_commit\n"


def test_dhcpcd_block_round_trips(net):
    with_block = net.Dhcpcd.render(DHCPCD, GOOD)
    assert "static ip_address=192.168.4.60/22" in with_block
    assert "static routers=192.168.4.1" in with_block
    assert net.Dhcpcd.render(with_block, GOOD).count(net.DHCPCD_BEGIN) == 1   # replaced, not stacked
    assert net.Dhcpcd.render(with_block, {"iface": "eth0", "method": "dhcp"}) == DHCPCD


def test_dhcpcd_leaves_hand_written_static_alone(net):
    hand = DHCPCD + "interface eth0\nstatic ip_address=192.168.4.9/22\n"
    assert net.Dhcpcd.has_foreign_static(hand, "eth0") is True
    assert net.Dhcpcd.has_foreign_static(hand, "wlan0") is False
    assert net.Dhcpcd.has_foreign_static(net.Dhcpcd.render(DHCPCD, GOOD), "eth0") is False


# ── NetworkManager (Raspberry Pi OS Bookworm) ───────────────────────────────

def test_networkmanager_commands(net, monkeypatch):
    calls = []

    class R:
        def __init__(self, out=""):
            self.stdout, self.stderr, self.returncode = out, "", 0

    def fake_run(argv, timeout=60, check=True):
        calls.append(argv)
        if argv[:3] == ["nmcli", "-g", "GENERAL.CON-UUID"]:
            return R("1b2c-uuid\n")
        if argv[:2] == ["nmcli", "-t"]:
            return R("ipv4.method:auto\nipv4.addresses:\nipv4.gateway:\nipv4.dns:\nipv4.ignore-auto-dns:no\n")
        return R()
    monkeypatch.setattr(net, "run", fake_run)
    nm = net.NetworkManager()
    backup = nm.backup("eth0")
    assert backup["uuid"] == "1b2c-uuid" and backup["values"]["ipv4.method"] == "auto"
    nm.apply(GOOD, backup)
    mod = next(c for c in calls if c[:3] == ["nmcli", "connection", "modify"])
    assert mod[3] == "1b2c-uuid"
    kv = dict(zip(mod[4::2], mod[5::2]))
    assert kv["ipv4.method"] == "manual" and kv["ipv4.addresses"] == "192.168.4.60/22"
    assert kv["ipv4.gateway"] == "192.168.4.1" and kv["ipv4.ignore-auto-dns"] == "yes"
    assert ["nmcli", "connection", "up", "1b2c-uuid"] in calls
    calls.clear()
    nm.restore(backup)
    kv = dict(zip(calls[0][4::2], calls[0][5::2]))
    assert kv["ipv4.method"] == "auto" and kv["ipv4.addresses"] == ""


# ── the provisional-change flow ─────────────────────────────────────────────

class FakeBackend:
    name = "fake"
    log = []
    fail_apply = False

    def backup(self, iface):
        return {"was": "dhcp"}

    def apply(self, spec, backup):
        FakeBackend.log.append(("apply", spec["method"]))
        if FakeBackend.fail_apply:
            raise RuntimeError("boom")

    def restore(self, backup):
        FakeBackend.log.append(("restore", backup["was"]))


@pytest.fixture
def flow(net, monkeypatch):
    FakeBackend.log, FakeBackend.fail_apply = [], False
    events = []
    monkeypatch.setattr(net, "detect_backend", lambda: FakeBackend())
    monkeypatch.setitem(net.BACKENDS, "fake", FakeBackend)
    monkeypatch.setattr(net, "arm_timer", lambda s: events.append(("arm", s)))
    monkeypatch.setattr(net, "disarm_timer", lambda: events.append(("disarm",)))
    monkeypatch.setattr(net, "wait_for", lambda iface, spec, timeout=40: True)
    return net, events


def test_apply_arms_the_revert_before_touching_anything(flow, monkeypatch):
    net, events = flow
    order = []
    monkeypatch.setattr(net, "arm_timer", lambda s: order.append("arm"))
    monkeypatch.setattr(FakeBackend, "apply", lambda self, spec, b: order.append("apply"))
    r = net.do_apply({**GOOD, "timeout": 120})
    assert r["ok"] and order == ["arm", "apply"]
    assert net.load_pending()["spec"]["address"] == "192.168.4.60"


def test_confirm_keeps_it(flow):
    net, events = flow
    net.do_apply(GOOD)
    assert net.do_confirm() == {"ok": True, "confirmed": True}
    assert net.load_pending() is None and ("disarm",) in events
    assert ("restore", "dhcp") not in FakeBackend.log


def test_timer_revert_puts_the_old_settings_back(flow):
    net, _ = flow
    net.do_apply(GOOD)
    assert net.main(["--revert"])["reverted"] is True
    assert FakeBackend.log[-1] == ("restore", "dhcp") and net.load_pending() is None


def test_unconfirmed_change_is_undone_at_boot(flow):
    net, _ = flow
    net.do_apply(GOOD)
    assert net.main(["--boot-check"])["reverted"] is True
    assert net.main(["--boot-check"])["reverted"] is False          # nothing left to undo


def test_a_failed_apply_restores_and_disarms(flow):
    net, events = flow
    FakeBackend.fail_apply = True
    with pytest.raises(RuntimeError):
        net.do_apply(GOOD)
    assert FakeBackend.log == [("apply", "static"), ("restore", "dhcp")]
    assert ("disarm",) in events and net.load_pending() is None


def test_address_that_never_appears_is_rolled_back(flow, monkeypatch):
    net, _ = flow
    monkeypatch.setattr(net, "wait_for", lambda iface, spec, timeout=40: False)
    with pytest.raises(net.Refused, match="old settings were put back"):
        net.do_apply(GOOD)
    assert FakeBackend.log[-1] == ("restore", "dhcp") and net.load_pending() is None


def test_only_one_change_at_a_time(flow):
    net, _ = flow
    net.do_apply(GOOD)
    with pytest.raises(net.Refused, match="already waiting"):
        net.do_apply({**GOOD, "address": "192.168.4.61"})


def test_a_second_change_is_refused_with_a_code_the_app_acts_on(flow):
    net, _ = flow
    net.do_apply(GOOD)
    with pytest.raises(net.Refused) as e:
        net.do_apply({**GOOD, "method": "dhcp"})
    assert e.value.code == "busy"


def test_busy_code_survives_the_request_file_round_trip(flow, tmp_path, monkeypatch):
    net, _ = flow
    net.do_apply(GOOD)
    _conf(net, tmp_path, monkeypatch, {"action": "apply", "iface": "eth0", "method": "dhcp"})
    r = net.main([])
    assert r["ok"] is False and r["code"] == "busy"


def test_a_timer_that_could_not_be_armed_leaves_nothing_behind(flow, monkeypatch):
    """The record is written before the timer is armed. If arming failed, the
    record stayed with no timer to clear it -- and every later change was
    refused as 'already waiting' until a reboot."""
    net, _ = flow
    def boom(seconds):
        raise net.Refused("Failed to start transient timer unit")
    monkeypatch.setattr(net, "arm_timer", boom)
    with pytest.raises(net.Refused, match="transient timer"):
        net.do_apply(GOOD)
    assert net.load_pending() is None and FakeBackend.log == []      # nothing touched
    monkeypatch.setattr(net, "arm_timer", lambda s: None)
    assert net.do_apply({**GOOD, "method": "dhcp"})["ok"]            # and nothing blocked


def _stale_record(net, seconds_ago=120):
    import time as _t
    net.save_pending({"backend": "fake", "iface": "eth0", "backup": {"was": "dhcp"},
                      "spec": GOOD, "deadline": int(_t.time()) - seconds_ago})


def test_status_undoes_a_change_nothing_else_will(flow, monkeypatch):
    net, _ = flow
    monkeypatch.setattr(net, "describe_config", lambda b: {})
    monkeypatch.setattr(net, "revert_scheduled", lambda: False)
    _stale_record(net)
    r = net.do_status()
    assert r["pending"] is None and r["healed"] is True
    assert FakeBackend.log[-1] == ("restore", "dhcp") and net.load_pending() is None


def test_a_change_whose_revert_is_still_coming_is_left_alone(flow, monkeypatch):
    net, _ = flow
    monkeypatch.setattr(net, "describe_config", lambda b: {})
    monkeypatch.setattr(net, "revert_scheduled", lambda: True)      # timer fired, revert running
    _stale_record(net)
    r = net.do_status()
    assert r["pending"]["spec"]["address"] == "192.168.4.60" and r["healed"] is False
    assert FakeBackend.log == []


def test_a_change_inside_its_window_is_never_healed(flow, monkeypatch):
    net, _ = flow
    monkeypatch.setattr(net, "describe_config", lambda b: {})
    monkeypatch.setattr(net, "revert_scheduled", lambda: False)
    net.do_apply(GOOD)
    r = net.do_status()
    assert 170 <= r["pending"]["remaining"] <= 180 and r["healed"] is False


def test_apply_clears_a_stale_change_and_goes_ahead(flow, monkeypatch):
    net, _ = flow
    monkeypatch.setattr(net, "revert_scheduled", lambda: False)
    _stale_record(net)
    assert net.do_apply({**GOOD, "method": "dhcp"})["ok"]
    assert FakeBackend.log == [("restore", "dhcp"), ("apply", "dhcp")]


def test_revert_scheduled_reads_systemd(net, monkeypatch):
    states = {}
    def fake_run(argv, **k):
        return _R(states.get(argv[-1], "inactive") + "\n")
    monkeypatch.setattr(net.subprocess, "run", fake_run)
    assert net.revert_scheduled() is False
    states["pilink-net-revert.service"] = "activating"
    assert net.revert_scheduled() is True
    def broken(argv, **k):
        raise FileNotFoundError("systemctl")
    monkeypatch.setattr(net.subprocess, "run", broken)
    assert net.revert_scheduled() is True          # can't tell -> never undo early


def test_one_action_at_a_time(net):
    fd = net.lock()
    try:
        with pytest.raises(net.Refused, match="still being made"):
            net.lock(wait=0.6)
    finally:
        os.close(fd)
    os.close(net.lock(wait=0.6))                   # free again once released


# ── the sudo boundary ───────────────────────────────────────────────────────

def test_arguments_are_refused_through_sudo(net, monkeypatch):
    monkeypatch.setenv("SUDO_USER", "spencermoya")
    assert net.main(["--revert"]) == {"ok": False, "error": "pilink-network takes no arguments when run through sudo."}


def _conf(net, tmp_path, monkeypatch, req, uid=None, mode=0o600):
    path = tmp_path / "network_request.json"
    path.write_text(json.dumps(req))
    path.chmod(mode)
    conf = tmp_path / "pilink-network.conf"
    conf.write_text(json.dumps({"owner_uid": os.getuid() if uid is None else uid, "request": str(path)}))
    monkeypatch.setattr(net, "CONF", str(conf))
    monkeypatch.setenv("SUDO_USER", "spencermoya")


def test_request_file_must_belong_to_the_service_user(net, tmp_path, monkeypatch):
    _conf(net, tmp_path, monkeypatch, {"action": "status"}, uid=os.getuid() + 1)
    assert "unsafe ownership" in net.main([])["error"]


def test_request_file_must_not_be_group_writable(net, tmp_path, monkeypatch):
    _conf(net, tmp_path, monkeypatch, {"action": "status"}, mode=0o620)
    assert "unsafe ownership" in net.main([])["error"]


def test_status_through_the_request_file(net, tmp_path, monkeypatch):
    _conf(net, tmp_path, monkeypatch, {"action": "status"})
    monkeypatch.setattr(net, "detect_backend", lambda: None)
    r = net.main([])
    assert r["ok"] and r["backend"] is None and r["pending"] is None


# ── describing what's configured (and what's silently ignored) ─────────────

class _R:
    def __init__(self, out=""):
        self.stdout, self.stderr, self.returncode = out, "", 0


def test_networkmanager_describes_a_manual_connection(net, monkeypatch):
    def fake_run(argv, timeout=60, check=True):
        if argv[:3] == ["nmcli", "-g", "GENERAL.CON-UUID"]:
            return _R("u-1\n")
        return _R("ipv4.method:manual\nipv4.addresses:192.168.4.88/22\nconnection.id:Wired connection 1\n")
    monkeypatch.setattr(net, "run", fake_run)
    d = net.NetworkManager().describe("eth0")
    assert d["method"] == "manual" and d["addresses"] == ["192.168.4.88/22"]
    assert "Wired connection 1" in d["where"]


def test_networkmanager_describes_dhcp(net, monkeypatch):
    monkeypatch.setattr(net, "run", lambda argv, timeout=60, check=True:
                        _R("u-1\n") if "GENERAL.CON-UUID" in argv else
                        _R("ipv4.method:auto\nipv4.addresses:\nconnection.id:preconfigured\n"))
    assert net.NetworkManager().describe("wlan0")["method"] == "auto"


def test_dhcpcd_statics_parsed_and_comments_ignored(net):
    text = ("hostname\n# interface eth0\n# static ip_address=10.0.0.9/24\n"
            "interface eth0\nstatic ip_address=192.168.4.88/22\nstatic routers=192.168.4.1\n"
            "interface wlan0\n")
    assert net.Dhcpcd.statics(text) == {"eth0": "192.168.4.88/22"}


def test_bookworm_dhcpcd_static_is_flagged_as_never_applied(net, tmp_path, monkeypatch):
    """The usual reason a Pi 'set to a fixed address' is still on DHCP."""
    conf = tmp_path / "dhcpcd.conf"
    conf.write_text("interface eth0\nstatic ip_address=192.168.4.88/22\n")
    monkeypatch.setattr(net, "DHCPCD_CONF", str(conf))

    class NM:
        name = "networkmanager"

        def describe(self, iface):
            return {"method": "auto", "where": "NetworkManager connection"}
    monkeypatch.setattr(net.os, "listdir", lambda p: ["eth0", "lo", "tailscale0", "wlan0"])
    cfg = net.describe_config(NM())
    assert set(cfg["ifaces"]) == {"eth0", "wlan0"}                 # virtual ones skipped
    (stray,) = cfg["strays"]
    assert stray["iface"] == "eth0" and stray["address"] == "192.168.4.88/22"
    assert "NetworkManager" in stray["why"] and "never applied" in stray["why"]


def test_dhcpcd_is_not_a_stray_when_dhcpcd_runs_the_network(net, tmp_path, monkeypatch):
    conf = tmp_path / "dhcpcd.conf"
    conf.write_text("interface eth0\nstatic ip_address=192.168.4.88/22\n")
    monkeypatch.setattr(net, "DHCPCD_CONF", str(conf))
    monkeypatch.setattr(net.os, "listdir", lambda p: ["eth0"])
    cfg = net.describe_config(net.Dhcpcd())
    assert cfg["strays"] == [] and cfg["ifaces"]["eth0"]["method"] == "manual"


@needs_netplan
def test_netplan_describes_from_the_merged_config(net, tmp_path, monkeypatch):
    root = tmp_path / "root"
    (root / "etc" / "netplan").mkdir(parents=True)
    (root / "etc/netplan/50-cloud-init.yaml").write_text(CLOUD_INIT)
    (root / "etc/netplan/50-cloud-init.yaml").chmod(0o600)
    monkeypatch.setattr(net, "is_wireless", lambda i: False)
    monkeypatch.setattr(net, "NETPLAN_FILE", str(root / "etc/netplan/90-pilink.yaml"))
    real_run = net.run
    monkeypatch.setattr(net, "run", lambda argv, timeout=60, check=True:
                        real_run(argv[:2] + ["--root-dir", str(root)] + argv[2:], timeout, check)
                        if argv[:2] == ["netplan", "get"] else real_run(argv, timeout, check))
    assert net.Netplan().describe("eth0")["method"] == "auto"
    (root / "etc/netplan/90-pilink.yaml").write_text(net.Netplan.render(GOOD))
    (root / "etc/netplan/90-pilink.yaml").chmod(0o600)
    d = net.Netplan().describe("eth0")
    assert d["method"] == "manual" and d["addresses"] == ["192.168.4.60/22"] and "PiLink" in d["where"]
