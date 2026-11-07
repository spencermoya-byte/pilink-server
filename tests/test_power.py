"""get_power: sysfs battery/mains, NUT UPS, Pi undervoltage. Functions extracted via ast."""
import ast
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
NAMES = {"_read_num", "_battery_eta", "_power_sysfs", "_power_nut", "_power_throttle", "get_power"}


def load():
    tree = ast.parse(SERVER.read_text())
    keep = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in NAMES]
    ns = {"Path": Path, "subprocess": subprocess, "shutil": shutil}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(SERVER), "exec"), ns)  # noqa: S102
    return ns["get_power"]


def supply(base, name, **files):
    d = base / name
    d.mkdir(parents=True)
    for k, v in files.items():
        (d / k).write_text(str(v) + "\n")


def fake_run(outputs):
    def run(cmd, **kw):
        return SimpleNamespace(stdout=outputs[tuple(cmd)])
    return run


def which_only(*names):
    return lambda n: f"/usr/bin/{n}" if n in names else None


def test_none_found(tmp_path):
    assert load()(str(tmp_path / "nope"), which=which_only()) is None
    supply(tmp_path, "AC", type="Mains", online=1)
    assert load()(str(tmp_path), which=which_only()) is None


def test_laptop_battery(tmp_path):
    supply(tmp_path, "BAT0", type="Battery", capacity=42, status="Discharging",
           energy_now=20000000, power_now=10000000)
    supply(tmp_path, "AC", type="Mains", online=0)
    p = load()(str(tmp_path), which=which_only())
    assert p["battery"] == {"percent": 42, "status": "Discharging", "charging": False, "runtimeSeconds": 7200}
    assert p["acOnline"] is False


def test_battery_explicit_time(tmp_path):
    supply(tmp_path, "BAT0", type="Battery", capacity=90, status="Charging", time_to_full_now=900)
    p = load()(str(tmp_path), which=which_only())
    assert p["battery"]["charging"] is True and p["battery"]["runtimeSeconds"] == 900


def test_ups_on_battery(tmp_path):
    out = {("upsc", "-l"): "myups\n",
           ("upsc", "myups"): "battery.charge: 77\nbattery.runtime: 1200\nups.status: OB LB\n"}
    p = load()(str(tmp_path), run=fake_run(out), which=which_only("upsc"))
    assert p["ups"] == {"status": "OB LB", "onBattery": True, "lowBattery": True,
                        "percent": 77, "runtimeSeconds": 1200}


def test_pi_undervoltage_only_on_pi(tmp_path):
    out = {("vcgencmd", "get_throttled"): "throttled=0x50005\n"}
    run, which = fake_run(out), which_only("vcgencmd")
    p = load()(str(tmp_path), kind="raspberry_pi", run=run, which=which)
    assert p["throttle"] == {"undervoltageNow": True, "undervoltageSinceBoot": True}
    assert load()(str(tmp_path), kind="pc", run=run, which=which) is None


def test_errors_never_fatal(tmp_path):
    def boom(*a, **k):
        raise subprocess.TimeoutExpired("upsc", 2)
    assert load()(str(tmp_path), run=boom, which=which_only("upsc")) is None
