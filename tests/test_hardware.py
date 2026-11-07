"""get_hardware: device-tree -> DMI -> generic; kind classification."""
import ast
import os
import platform
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / "pilink-server.py"
NAMES = {"_DMI_PLACEHOLDERS", "_VM_MARKERS", "_read_clean", "_dmi_value", "_dmi_model", "get_hardware"}


def load():
    tree = ast.parse(SERVER.read_text())
    keep = []
    for n in tree.body:
        if isinstance(n, ast.FunctionDef) and n.name in NAMES:
            keep.append(n)
        elif isinstance(n, ast.Assign) and getattr(n.targets[0], "id", None) in NAMES:
            keep.append(n)
    ns = {"os": os, "platform": platform}
    exec(compile(ast.Module(body=keep, type_ignores=[]), str(SERVER), "exec"), ns)  # noqa: S102
    return ns["get_hardware"]


def run(tmp_path, dt=None, dmi=None, cpuinfo=""):
    d = tmp_path / "dmi"
    d.mkdir()
    for k, v in (dmi or {}).items():
        (d / k).write_text(v + "\n")
    dtp = tmp_path / "model"
    if dt is not None:
        dtp.write_bytes(dt)
    cpu = tmp_path / "cpuinfo"
    cpu.write_text(cpuinfo)
    return load()(str(dtp), str(d), str(cpu))


def test_raspberry_pi(tmp_path):
    assert run(tmp_path, dt=b"Raspberry Pi 4 Model B Rev 1.5\x00") == (
        "Raspberry Pi 4 Model B Rev 1.5", "raspberry_pi")


def test_other_sbc(tmp_path):
    assert run(tmp_path, dt=b"Radxa ROCK 5B\x00")[1] == "sbc"


def test_lenovo_thinkcentre(tmp_path):
    r = run(tmp_path, dmi={"sys_vendor": "LENOVO", "product_name": "10RUS0AB00",
                           "product_version": "ThinkCentre M715q"})
    assert r == ("Lenovo ThinkCentre M715q", "pc")


def test_placeholder_dmi_falls_back_generic(tmp_path):
    model, kind = run(tmp_path, dmi={"sys_vendor": "To be filled by O.E.M.",
                                     "product_name": "System Product Name",
                                     "board_vendor": "Default string", "board_name": "None"})
    assert kind == "unknown" and "Raspberry" not in model
    assert model == f"{platform.system()} {platform.machine()}"


def test_qemu_is_vm(tmp_path):
    model, kind = run(tmp_path, dmi={"sys_vendor": "QEMU", "product_name": "Standard PC (Q35 + ICH9, 2009)"})
    assert kind == "vm" and model.startswith("QEMU")
