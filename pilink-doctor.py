#!/usr/bin/env python3
"""
PiLink Doctor -- deterministic self-healing for pilink-server.

Runs as its own hardened root systemd service (so it can restart the server
unit, vacuum journald and reboot). The script itself is installed root-owned
under /usr/local/lib/pilink so the unprivileged server cannot rewrite it. Every CHECK_INTERVAL seconds it probes the server
(unit active + TCP port accepts), checks disk, memory, CPU temp and undervoltage,
and escalates: probe fails twice in a row -> restart; more than 3 restarts in
15 min and still down -> reboot (max 1 per 6h, config reboot_enabled).

Decisions are pure functions (step_probe, choose_disk_action, ...); side effects
live in run_*/main so tests can drive the logic with systemctl mocked.

Root-owned files (the server user can read the log but not write anything):
  /etc/pilink/doctor.json                   {"reboot_enabled": true}
  $STATE_DIRECTORY/doctor_state.json        restart history + last reboot
  $LOGS_DIRECTORY/doctor_events.jsonl       {"ts": epoch, "check", "result",
                       "action", "detail"?}; rotated at ~1MB, one backup (.1)
PILINK_DIR (env) is only read for the server port and rotated-log cleanup.
"""
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

CHECK_INTERVAL = 30
FAILS_BEFORE_RESTART = 2
RESTART_WINDOW_S = 15 * 60
MAX_RESTARTS_IN_WINDOW = 3
REBOOT_MIN_GAP_S = 6 * 3600
DISK_LOW_PCT = 10.0
DISK_ACTION_GAP_S = 600
LOG_CAP_BYTES = 1_000_000
UNIT = 'pilink-server'
DEFAULT_CONFIG = {'reboot_enabled': True}
CONFIG_PATH = '/etc/pilink/doctor.json'


def load_json(path, default):
    try:
        data = json.loads(Path(path).read_text())
        return data if isinstance(data, dict) else default
    except (OSError, ValueError):
        return default


def step_probe(state, ok, now, cfg):
    """Pure. Returns (new_state, action) with action None|'restart'|'reboot'."""
    st = {'fails': state.get('fails', 0), 'restarts': list(state.get('restarts', [])),
          'last_reboot': state.get('last_reboot', 0)}
    if ok:
        st['fails'] = 0
        return st, None
    st['fails'] += 1
    if st['fails'] < FAILS_BEFORE_RESTART:
        return st, None
    st['fails'] = 0
    st['restarts'] = [t for t in st['restarts'] if now - t < RESTART_WINDOW_S]
    if len(st['restarts']) > MAX_RESTARTS_IN_WINDOW:
        if cfg.get('reboot_enabled', True) and now - st['last_reboot'] >= REBOOT_MIN_GAP_S:
            st['last_reboot'] = now
            st['restarts'] = []
            return st, 'reboot'
    st['restarts'].append(now)
    return st, 'restart'


def choose_disk_action(free_pct, now, last_action):
    """Pure. Returns the list of cleanup actions for this tick."""
    if free_pct >= DISK_LOW_PCT or now - last_action < DISK_ACTION_GAP_S:
        return []
    return ['vacuum_journal', 'clean_pilink_files']


def is_pilink_rotated(name):
    """Pure. True for rotated pilink logs we may delete (never the live file)."""
    return bool(re.fullmatch(r'(events|errors|audit|agent)\.jsonl\.\d+', name)
                or re.fullmatch(r'pilink-[\w.-]*\.(tmp|log)(\.\d+)?', name))


def append_event(path, event, cap=LOG_CAP_BYTES):
    """Append one JSON line; rotate to path.1 (single backup) once past cap."""
    p = Path(path)
    line = json.dumps(event, separators=(',', ':')) + '\n'
    try:
        if p.exists() and p.stat().st_size + len(line) > cap:
            os.replace(p, str(p) + '.1')
        with open(p, 'a') as f:
            f.write(line)
        os.chmod(p, 0o644)
    except OSError:
        pass


def read_port(pilink_dir):
    """Same source of truth as the server: its module-level PORT constant."""
    if not pilink_dir:
        return 7788
    try:
        m = re.search(r'^PORT\s*=\s*(\d+)', (Path(pilink_dir) / 'pilink-server.py').read_text(), re.M)
        return int(m.group(1)) if m else 7788
    except OSError:
        return 7788


def unit_active(run=subprocess.run):
    try:
        r = run(['systemctl', 'is-active', UNIT], capture_output=True, text=True, timeout=10)
        return r.stdout.strip() == 'active'
    except (OSError, subprocess.SubprocessError):
        return False


def port_open(port, host='127.0.0.1'):
    try:
        with socket.create_connection((host, port), timeout=3):
            return True
    except OSError:
        return False


def info_checks():
    """Log-only readings: [(check, result, detail)] where result is ok|warn."""
    out = []
    try:
        mem = {k: int(v.split()[0]) for k, v in (ln.split(':', 1) for ln in Path('/proc/meminfo').read_text().splitlines())}
        pct = 100.0 * mem['MemAvailable'] / mem['MemTotal']
        out.append(('memory', 'warn' if pct < 10 else 'ok', f'{pct:.0f}% available'))
    except (OSError, KeyError, ValueError):
        pass
    try:
        t = int(Path('/sys/class/thermal/thermal_zone0/temp').read_text()) / 1000.0
        out.append(('cpu_temp', 'warn' if t >= 80 else 'ok', f'{t:.1f}C'))
    except (OSError, ValueError):
        pass
    if shutil.which('vcgencmd'):
        try:
            r = subprocess.run(['vcgencmd', 'get_throttled'], capture_output=True, text=True, timeout=2)
            v = int(r.stdout.strip().split('=')[1], 16)
            out.append(('undervoltage', 'warn' if v & 0x1 else 'ok', hex(v)))
        except (OSError, subprocess.SubprocessError, IndexError, ValueError):
            pass
    return out


def remove_rotated(directory):
    """Delete pilink rotated files directly inside `directory`. Root acts in a
    user-owned dir, so: lstat only, regular files only, no symlinks, no descent."""
    try:
        names = os.listdir(directory)
    except OSError:
        return
    for name in names:
        if not is_pilink_rotated(name):
            continue
        path = os.path.join(directory, name)
        try:
            if stat.S_ISREG(os.lstat(path).st_mode):
                os.unlink(path)
        except OSError:
            pass


def run_disk_cleanup(actions, pilink_dir, run=subprocess.run):
    if 'vacuum_journal' in actions:
        run(['journalctl', '--vacuum-size=100M'], capture_output=True, timeout=120)
    if 'clean_pilink_files' in actions and pilink_dir:
        remove_rotated(str(pilink_dir))


class Doctor:
    def __init__(self, state_dir, log_dir, pilink_dir=None, config_path=CONFIG_PATH,
                 run=subprocess.run, clock=time.time):
        self.state_dir, self.log_dir = Path(state_dir), Path(log_dir)
        self.pilink_dir, self.config_path = pilink_dir, config_path
        self.run, self.clock = run, clock
        self.state = load_json(self.state_dir / 'doctor_state.json', {})
        self.last_disk = 0
        self.last_ok = None

    def log(self, check, result, action=None, detail=None):
        ev = {'ts': int(self.clock()), 'check': check, 'result': result, 'action': action}
        if detail:
            ev['detail'] = detail
        append_event(self.log_dir / 'doctor_events.jsonl', ev)

    def save(self):
        p = self.state_dir / 'doctor_state.json'
        tmp = p.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.state))
        os.replace(tmp, p)

    def tick(self):
        cfg = {**DEFAULT_CONFIG, **load_json(self.config_path, {})}
        now = self.clock()
        ok = unit_active(self.run) and port_open(read_port(self.pilink_dir))
        self.state, action = step_probe(self.state, ok, now, cfg)
        if ok != self.last_ok or not ok:   # log changes and every failure
            self.log('server', 'ok' if ok else 'fail', action)
        self.last_ok = ok
        self.save()   # persist BEFORE any reboot
        if action == 'restart':
            self.run(['systemctl', 'restart', UNIT], capture_output=True, timeout=60)
        elif action == 'reboot':
            self.run(['systemctl', 'reboot'], capture_output=True, timeout=60)
        self.disk_tick(now)
        for check, result, detail in info_checks():
            if result != 'ok':
                self.log(check, result, None, detail)

    def disk_tick(self, now):
        u = shutil.disk_usage('/')
        free = 100.0 * u.free / u.total
        actions = choose_disk_action(free, now, self.last_disk)
        if actions:
            self.last_disk = now
            run_disk_cleanup(actions, self.pilink_dir, self.run)
            self.log('disk', 'low', ','.join(actions), f'{free:.1f}% free')


def main():
    d = os.environ.get('PILINK_DIR')
    doc = Doctor(os.environ.get('STATE_DIRECTORY', '/var/lib/pilink-doctor'),
                 os.environ.get('LOGS_DIRECTORY', '/var/log/pilink-doctor'), d)
    print(f'[doctor] watching {UNIT}, pilink dir {d}', flush=True)
    while True:
        try:
            doc.tick()
        except Exception as e:   # the doctor must never die from one bad tick
            print(f'[doctor] tick failed: {e}', file=sys.stderr, flush=True)
        time.sleep(CHECK_INTERVAL)


if __name__ == '__main__':
    main()
