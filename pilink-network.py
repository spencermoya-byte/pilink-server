#!/usr/bin/env python3
"""pilink-network: set a Pi's IP address to fixed or automatic, safely.

Installed by fix-permissions.sh as /usr/local/sbin/pilink-network, root-owned,
reachable from the PiLink service through ONE sudoers entry that permits it
with NO arguments. So this file is the privilege boundary: the service can
only ask, through a request file it owns, and everything is decided here.

Why this exists: setting a fixed address used to mean `sudo raspi-config` or
hand-editing a file -- and each distro keeps it somewhere different:

    NetworkManager  Raspberry Pi OS Bookworm/Trixie, Ubuntu Desktop   (nmcli)
    netplan         Ubuntu Server, i.e. dev-pi                        (/etc/netplan)
    dhcpcd          Raspberry Pi OS Bullseye and older                (/etc/dhcpcd.conf)

Changing a remote machine's address is the classic way to lose it, so every
change is provisional. The old settings are saved, the new ones applied and
checked, and a timer puts the old ones back unless the app reconnects at the
new address and confirms in time. An unconfirmed change is also undone at the
next boot.

Actions (from the request file, or root-only flags):
    status   what backend manages networking, and whether a change is pending
             (undoing one nothing else will ever undo -- see stale())
    apply    validate, back up, apply, verify, arm the revert timer
    confirm  the app reached the Pi at its new address: keep it
    revert   put the saved settings back now
    --revert       (root only; the timer runs this)
    --boot-check   (root only; at boot, undo anything left unconfirmed)
"""
import fcntl
import ipaddress
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time

CONF = '/etc/pilink-network.conf'          # {"owner_uid": N, "request": "/home/u/.pilink/network_request.json"}
STATE_DIR = '/var/lib/pilink'
PENDING = os.path.join(STATE_DIR, 'network-pending.json')
NETPLAN_DIR = '/etc/netplan'
NETPLAN_FILE = os.path.join(NETPLAN_DIR, '90-pilink.yaml')
DHCPCD_CONF = '/etc/dhcpcd.conf'
DHCPCD_BEGIN = '# BEGIN pilink'
DHCPCD_END = '# END pilink'
REVERT_UNIT = 'pilink-net-revert'
SELF = '/usr/local/sbin/pilink-network'
VERSION = 2
# A pending change still recorded this long after its deadline, with no
# revert timer left to run, was lost: nothing but a reboot would undo it.
STALE_GRACE = 30


class Refused(Exception):
    """A request we won't carry out, with a sentence the app can show, and
    optionally a code the app acts on (e.g. 'busy': show the waiting change)."""

    def __init__(self, msg, code=None):
        super().__init__(msg)
        self.code = code


# ── small utilities ────────────────────────────────────────────────────────

def run(argv, timeout=60, check=True):
    r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise Refused((r.stderr or r.stdout or f'{argv[0]} failed').strip().splitlines()[-1][:300])
    return r


def active(unit):
    try:
        return subprocess.run(['systemctl', 'is-active', '--quiet', unit], timeout=10).returncode == 0
    except Exception:
        return False


def write_atomic(path, text, mode):
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix='.pilink-')
    try:
        with os.fdopen(fd, 'w') as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def iface_addresses(iface):
    """[(ip, prefix, dynamic)] currently on the interface."""
    r = run(['ip', '-j', '-4', 'addr', 'show', 'dev', iface], check=False)
    out = []
    try:
        for link in json.loads(r.stdout or '[]'):
            for a in link.get('addr_info', []):
                if a.get('family') == 'inet':
                    out.append((a.get('local'), a.get('prefixlen'), bool(a.get('dynamic'))))
    except ValueError:
        pass
    return out


def is_wireless(iface):
    return os.path.isdir(f'/sys/class/net/{iface}/wireless')


# ── validation: the request is untrusted input ─────────────────────────────

IFACE_RE = re.compile(r'^[A-Za-z0-9_.-]{1,15}$')


def validate(req):
    """Return a clean spec or raise Refused. Nothing unvalidated reaches a
    config file or a command line."""
    iface = req.get('iface')
    if not isinstance(iface, str) or not IFACE_RE.match(iface) or iface == 'lo':
        raise Refused('Pick a network interface.')
    if not os.path.isdir(f'/sys/class/net/{iface}'):
        raise Refused(f'This Pi has no interface called {iface}.')
    method = req.get('method')
    if method == 'dhcp':
        return {'iface': iface, 'method': 'dhcp'}
    if method != 'static':
        raise Refused('Choose automatic or fixed.')
    try:
        prefix = int(req.get('prefix'))
        addr = ipaddress.IPv4Address(req.get('address'))
        gw = ipaddress.IPv4Address(req.get('gateway'))
    except (TypeError, ValueError):
        raise Refused('Address, subnet and router must be IPv4 addresses like 192.168.1.50.')
    if not 8 <= prefix <= 30:
        raise Refused('That subnet is outside what a home network uses (/8 to /30).')
    net = ipaddress.IPv4Network(f'{addr}/{prefix}', strict=False)
    if not addr.is_private or addr.is_loopback or addr.is_link_local:
        raise Refused(f'{addr} is not a home-network address.')
    if addr in (net.network_address, net.broadcast_address):
        raise Refused(f'{addr} is reserved on that subnet; pick another.')
    if gw not in net:
        raise Refused(f'The router {gw} is not on the same network as {addr}/{prefix}.')
    if gw == addr:
        raise Refused('The Pi and the router cannot share an address.')
    dns = req.get('dns') or [str(gw)]
    if not isinstance(dns, list) or not 1 <= len(dns) <= 3:
        raise Refused('Give one to three DNS servers.')
    try:
        dns = [str(ipaddress.IPv4Address(d)) for d in dns]
    except (TypeError, ValueError):
        raise Refused('DNS servers must be IPv4 addresses.')
    return {'iface': iface, 'method': 'static', 'address': str(addr), 'prefix': prefix,
            'gateway': str(gw), 'dns': dns}


# ── backends ───────────────────────────────────────────────────────────────

class NetworkManager:
    name = 'networkmanager'

    @staticmethod
    def detect():
        return shutil.which('nmcli') is not None and active('NetworkManager')

    def _uuid(self, iface):
        r = run(['nmcli', '-g', 'GENERAL.CON-UUID', 'device', 'show', iface], check=False)
        uuid = (r.stdout or '').strip()
        if not uuid:
            raise Refused(f'NetworkManager has no active connection on {iface}.')
        return uuid

    FIELDS = ('ipv4.method', 'ipv4.addresses', 'ipv4.gateway', 'ipv4.dns', 'ipv4.ignore-auto-dns')

    def backup(self, iface):
        uuid = self._uuid(iface)
        r = run(['nmcli', '-t', '-f', ','.join(self.FIELDS), 'connection', 'show', uuid])
        saved = {}
        for line in r.stdout.splitlines():
            k, _, v = line.partition(':')
            if k in self.FIELDS:
                saved[k] = v.replace('\\:', ':')
        return {'uuid': uuid, 'values': saved}

    def _modify(self, uuid, values):
        argv = ['nmcli', 'connection', 'modify', uuid]
        for k in self.FIELDS:
            if k in values:
                v = values[k]
                argv += [k, '' if v in ('--', None) else v]
        run(argv)
        run(['nmcli', 'connection', 'up', uuid], timeout=90)

    def apply(self, spec, backup):
        if spec['method'] == 'dhcp':
            values = {'ipv4.method': 'auto', 'ipv4.addresses': '', 'ipv4.gateway': '',
                      'ipv4.dns': '', 'ipv4.ignore-auto-dns': 'no'}
        else:
            values = {'ipv4.method': 'manual',
                      'ipv4.addresses': f"{spec['address']}/{spec['prefix']}",
                      'ipv4.gateway': spec['gateway'],
                      'ipv4.dns': ' '.join(spec['dns']),
                      'ipv4.ignore-auto-dns': 'yes'}
        self._modify(backup['uuid'], values)

    def restore(self, backup):
        # Empty settings come back from `nmcli -t` as "" (or "--"), which
        # _modify passes through as "" -- i.e. cleared, as they were.
        self._modify(backup['uuid'], dict(backup['values']))

    def describe(self, iface):
        r = run(['nmcli', '-g', 'GENERAL.CON-UUID', 'device', 'show', iface], check=False)
        uuid = (r.stdout or '').strip()
        if not uuid:
            return {'method': None, 'where': 'not managed by NetworkManager'}
        r = run(['nmcli', '-t', '-f', 'ipv4.method,ipv4.addresses,connection.id',
                 'connection', 'show', uuid], check=False)
        vals = {}
        for line in (r.stdout or '').splitlines():
            k, _, v = line.partition(':')
            vals[k] = v.replace('\\:', ':')
        m = vals.get('ipv4.method')
        return {'method': 'manual' if m == 'manual' else 'auto' if m == 'auto' else m,
                'addresses': [a.strip() for a in vals.get('ipv4.addresses', '').split(',') if a.strip()],
                'where': f"NetworkManager connection \u201c{vals.get('connection.id', '?')}\u201d"}


class Netplan:
    name = 'netplan'

    @staticmethod
    def detect():
        return shutil.which('netplan') is not None and os.path.isdir(NETPLAN_DIR)

    @staticmethod
    def _section(iface):
        return 'wifis' if is_wireless(iface) else 'ethernets'

    def _base_has_static(self, iface):
        """netplan APPENDS lists across files: an override can't remove an
        address or route the base config already sets. Read the merged base
        config (every file but ours) and refuse rather than stack on top."""
        with tempfile.TemporaryDirectory() as root:
            os.makedirs(os.path.join(root, 'etc', 'netplan'))
            for f in os.listdir(NETPLAN_DIR):
                if f.endswith('.yaml') and os.path.join(NETPLAN_DIR, f) != NETPLAN_FILE:
                    shutil.copy2(os.path.join(NETPLAN_DIR, f), os.path.join(root, 'etc', 'netplan', f))
            sect = self._section(iface)
            for key in ('addresses', 'routes', 'gateway4'):
                r = run(['netplan', 'get', '--root-dir', root, f'{sect}.{iface}.{key}'], check=False)
                if r.returncode != 0:
                    raise Refused('This version of netplan is too old for PiLink to change safely.')
                if r.stdout.strip() not in ('', 'null'):
                    return True
        return False

    def backup(self, iface):
        try:
            with open(NETPLAN_FILE) as fh:
                return {'existed': True, 'content': fh.read()}
        except FileNotFoundError:
            return {'existed': False, 'content': ''}

    @staticmethod
    def render(spec):
        """The override file. Indentation is netplan's; values are validated."""
        sect = 'wifis' if is_wireless(spec['iface']) else 'ethernets'
        head = f"# Written by PiLink. Delete this file to undo.\nnetwork:\n  version: 2\n  {sect}:\n    {spec['iface']}:\n"
        if spec['method'] == 'dhcp':
            return head + '      dhcp4: true\n'
        dns = ', '.join(spec['dns'])
        return head + (
            '      dhcp4: false\n'
            f"      addresses: [{spec['address']}/{spec['prefix']}]\n"
            '      routes:\n'
            '        - to: default\n'
            f"          via: {spec['gateway']}\n"
            '      nameservers:\n'
            f'        addresses: [{dns}]\n')

    def _apply_files(self):
        r = run(['netplan', 'generate'], check=False, timeout=60)
        if r.returncode != 0:
            raise Refused('netplan rejected the new settings: ' + (r.stderr or r.stdout).strip()[-200:])
        run(['netplan', 'apply'], timeout=120)

    def apply(self, spec, backup):
        # Checked for BOTH methods: with a hand-set address in the base config,
        # a fixed override would stack a second address and default route, and
        # "automatic" (removing our file) would quietly leave the hand-set one.
        if self._base_has_static(spec['iface']):
            raise Refused(f"{spec['iface']} already has a fixed address set by hand in {NETPLAN_DIR}. "
                          'Change it there; PiLink won’t stack a second one on top.')
        if spec['method'] == 'dhcp':
            # Automatic = the base config, which is DHCP on a stock install.
            if os.path.exists(NETPLAN_FILE):
                os.unlink(NETPLAN_FILE)
        else:
            write_atomic(NETPLAN_FILE, self.render(spec), 0o600)
        self._apply_files()     # on failure, do_apply restores the backup

    def describe(self, iface):
        sect = self._section(iface)
        get = lambda key: run(['netplan', 'get', f'{sect}.{iface}.{key}'], check=False).stdout.strip()  # noqa: E731
        addrs = [ln.strip().lstrip('-').strip().strip('"') for ln in get('addresses').splitlines()
                 if ln.strip().startswith('-')]
        dhcp = get('dhcp4') == 'true'
        ours = os.path.exists(NETPLAN_FILE)
        where = NETPLAN_DIR + (' (set by PiLink)' if ours and addrs else '')
        return {'method': 'manual' if addrs else 'auto' if dhcp else None,
                'addresses': addrs, 'where': where}

    def restore(self, backup):
        if backup['existed']:
            write_atomic(NETPLAN_FILE, backup['content'], 0o600)
        elif os.path.exists(NETPLAN_FILE):
            os.unlink(NETPLAN_FILE)
        run(['netplan', 'apply'], timeout=120, check=False)


class Dhcpcd:
    name = 'dhcpcd'

    @staticmethod
    def detect():
        return os.path.exists(DHCPCD_CONF) and active('dhcpcd')

    def backup(self, iface):
        with open(DHCPCD_CONF) as fh:
            return {'content': fh.read()}

    @staticmethod
    def strip_block(text):
        out, skipping = [], False
        for line in text.splitlines():
            if line.strip() == DHCPCD_BEGIN:
                skipping = True
                continue
            if line.strip() == DHCPCD_END:
                skipping = False
                continue
            if not skipping:
                out.append(line)
        while out and not out[-1].strip():
            out.pop()
        return '\n'.join(out) + '\n'

    @staticmethod
    def has_foreign_static(text, iface):
        """A hand-written `interface eth0` stanza with static lines: ours would
        fight it, so leave it to whoever wrote it."""
        current = None
        for line in Dhcpcd.strip_block(text).splitlines():
            s = line.strip()
            if s.startswith('interface '):
                current = s.split(None, 1)[1].strip()
            elif current == iface and s.startswith('static '):
                return True
        return False

    @staticmethod
    def statics(text):
        """{iface: address} for every `interface X` + `static ip_address=` pair."""
        out, current = {}, None
        for line in text.splitlines():
            s = line.strip()
            if s.startswith('#'):
                continue
            if s.startswith('interface '):
                current = s.split(None, 1)[1].strip()
            elif current and s.startswith('static ip_address='):
                out[current] = s.split('=', 1)[1].strip()
        return out

    def describe(self, iface):
        with open(DHCPCD_CONF) as fh:
            st = self.statics(fh.read())
        return {'method': 'manual' if iface in st else 'auto',
                'addresses': [st[iface]] if iface in st else [], 'where': DHCPCD_CONF}

    @staticmethod
    def render(text, spec):
        base = Dhcpcd.strip_block(text)
        if spec['method'] == 'dhcp':
            return base
        return base + (
            f"\n{DHCPCD_BEGIN}\n"
            f"interface {spec['iface']}\n"
            f"static ip_address={spec['address']}/{spec['prefix']}\n"
            f"static routers={spec['gateway']}\n"
            f"static domain_name_servers={' '.join(spec['dns'])}\n"
            f"{DHCPCD_END}\n")

    def apply(self, spec, backup):
        if self.has_foreign_static(backup['content'], spec['iface']):
            raise Refused(f"{DHCPCD_CONF} already sets a fixed address for {spec['iface']} by hand. "
                          'Change it there.')
        write_atomic(DHCPCD_CONF, self.render(backup['content'], spec), 0o644)
        run(['systemctl', 'restart', 'dhcpcd'], timeout=60)

    def restore(self, backup):
        write_atomic(DHCPCD_CONF, backup['content'], 0o644)
        run(['systemctl', 'restart', 'dhcpcd'], timeout=60, check=False)


BACKENDS = {b.name: b for b in (NetworkManager, Netplan, Dhcpcd)}


def detect_backend():
    # Order matters: Bookworm still ships dhcpcd.conf on upgraded systems while
    # NetworkManager is what actually runs; Ubuntu Desktop has both netplan and
    # NetworkManager, with netplan handing everything to NM.
    for b in (NetworkManager, Netplan, Dhcpcd):
        if b.detect():
            return b()
    return None


# ── pending change bookkeeping + revert timer ─────────────────────────────

def load_pending():
    try:
        with open(PENDING) as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


def save_pending(p):
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    write_atomic(PENDING, json.dumps(p), 0o600)


def clear_pending():
    try:
        os.unlink(PENDING)
    except FileNotFoundError:
        pass


def disarm_timer():
    for suffix in ('timer', 'service'):
        subprocess.run(['systemctl', 'stop', f'{REVERT_UNIT}.{suffix}'], capture_output=True, timeout=20)
        subprocess.run(['systemctl', 'reset-failed', f'{REVERT_UNIT}.{suffix}'], capture_output=True, timeout=20)


def arm_timer(seconds):
    disarm_timer()
    run(['systemd-run', f'--unit={REVERT_UNIT}', f'--on-active={int(seconds)}s',
         '--timer-property=AccuracySec=1s', SELF, '--revert'])


def revert_scheduled():
    """Will the revert timer -- or the revert it started -- still run?"""
    for unit in (f'{REVERT_UNIT}.timer', f'{REVERT_UNIT}.service'):
        try:
            r = subprocess.run(['systemctl', 'show', '-p', 'ActiveState', '--value', unit],
                               capture_output=True, text=True, timeout=10)
        except Exception:
            return True       # can't tell: never undo early on a guess
        if r.stdout.strip() in ('active', 'activating', 'reloading', 'deactivating'):
            return True
    return False


def stale(p):
    """A pending change nothing will ever undo: past its deadline, and no
    revert left to run (the timer was lost, or couldn't be armed). Left alone
    it blocks every new change until a reboot -- so it's undone the way the
    timer would have, the next time anything asks."""
    return time.time() > (p.get('deadline') or 0) + STALE_GRACE and not revert_scheduled()


def heal():
    try:
        do_revert()
    except Exception:
        clear_pending()       # do_revert clears it too; never leave the blocker behind


def wait_for(iface, spec, timeout=40):
    """Did the interface actually take the new settings?"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        addrs = iface_addresses(iface)
        if spec['method'] == 'static':
            if any(ip == spec['address'] for ip, _, _ in addrs):
                return True
        elif any(dyn for _, _, dyn in addrs):
            return True
        time.sleep(1)
    return False


# ── actions ────────────────────────────────────────────────────────────────

LABELS = {'networkmanager': 'NetworkManager', 'netplan': 'netplan', 'dhcpcd': 'dhcpcd'}
VIRTUAL = ('lo', 'tailscale', 'docker', 'veth', 'br-', 'virbr', 'wg')


def describe_config(b):
    """How each interface is configured, and where -- read as root, so it sees
    files the service can't (netplan's are 0600).

    Also `strays`: a fixed address written somewhere the active network
    manager doesn't read. The classic one: Raspberry Pi OS Bookworm moved to
    NetworkManager, but most guides still say to edit /etc/dhcpcd.conf --
    which NetworkManager ignores, so the "fixed" address never took effect.
    """
    ifaces = {}
    try:
        names = sorted(n for n in os.listdir('/sys/class/net')
                       if IFACE_RE.match(n) and not n.startswith(VIRTUAL))
    except OSError:
        names = []
    for n in names:
        try:
            ifaces[n] = b.describe(n) if b else {'method': None}
        except Exception as e:      # one odd interface mustn't hide the rest
            ifaces[n] = {'method': None, 'error': str(e)[:120]}
    strays = []
    if (b is None or b.name != 'dhcpcd') and os.path.exists(DHCPCD_CONF):
        try:
            with open(DHCPCD_CONF) as fh:
                for iface, addr in Dhcpcd.statics(fh.read()).items():
                    strays.append({'file': DHCPCD_CONF, 'iface': iface, 'address': addr,
                                   'why': f"{LABELS.get(b.name, 'Another tool') if b else 'Nothing'} manages this "
                                          'Pi\u2019s network and doesn\u2019t read this file, so this address was never applied.'})
        except OSError:
            pass
    return {'ifaces': ifaces, 'strays': strays}


def do_status():
    b = detect_backend()
    p = load_pending()
    healed = False
    if p and stale(p):
        heal()
        p, healed = None, True
    pending = None
    if p:
        # `remaining` as the Pi counts it, so the app's countdown doesn't
        # depend on the phone's clock agreeing with the Pi's.
        pending = {'spec': p.get('spec'), 'deadline': p.get('deadline'),
                   'remaining': max(0, int((p.get('deadline') or 0) - time.time()))}
    return {'ok': True, 'version': VERSION, 'backend': b.name if b else None,
            'pending': pending, 'healed': healed, 'config': describe_config(b)}


def do_apply(req):
    spec = validate(req)
    p = load_pending()
    if p and stale(p):
        heal()
        p = None
    if p:
        raise Refused('A network change is already waiting to be confirmed.', code='busy')
    b = detect_backend()
    if b is None:
        raise Refused('Couldn’t tell how this Pi manages its network (no NetworkManager, netplan or dhcpcd).')
    timeout = int(req.get('timeout') or 180)
    timeout = max(60, min(timeout, 600))
    backup = b.backup(spec['iface'])
    # Record the backup and arm the revert timer BEFORE touching anything: if
    # this process dies mid-apply, the timer (or, failing that, the next boot)
    # still puts the old settings back.
    save_pending({'backend': b.name, 'iface': spec['iface'], 'backup': backup, 'spec': spec,
                  'deadline': int(time.time()) + timeout})
    try:
        arm_timer(timeout)
    except Exception:
        # Nothing has been touched yet. A record left here with no timer
        # would refuse every later change ("already waiting") until a reboot.
        clear_pending()
        raise
    try:
        b.apply(spec, backup)
        if not wait_for(spec['iface'], spec):
            raise Refused('The Pi didn’t take the new address, so its old settings were put back.')
    except Exception:
        try:
            disarm_timer()
            b.restore(backup)
        finally:
            clear_pending()
        raise
    return {'ok': True, 'backend': b.name, 'spec': spec, 'confirmBy': int(time.time()) + timeout}


def do_confirm():
    disarm_timer()
    had = load_pending() is not None
    clear_pending()
    return {'ok': True, 'confirmed': had}


def do_revert():
    disarm_timer()
    p = load_pending()
    if not p:
        return {'ok': True, 'reverted': False}
    try:
        BACKENDS[p['backend']]().restore(p['backup'])
    finally:
        clear_pending()
    return {'ok': True, 'reverted': True, 'spec': p.get('spec')}


def read_request():
    try:
        with open(CONF) as fh:
            conf = json.load(fh)
        path, owner = conf['request'], int(conf['owner_uid'])
    except (OSError, ValueError, KeyError):
        raise Refused('pilink-network is not configured; run fix-permissions.sh.')
    try:
        info = os.lstat(path)
    except OSError:
        raise Refused('No network request found.')
    if not stat.S_ISREG(info.st_mode) or info.st_uid != owner \
            or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise Refused('The network request file has unsafe ownership or permissions.')
    if info.st_size > 4096:
        raise Refused('The network request is too large.')
    with open(path) as fh:
        return json.load(fh)


def lock(wait=120):
    """One action at a time: the app's requests, the revert timer and the boot
    check must never interleave (a status that saw the timer's revert half
    done could undo it twice). Returns the fd; closing it releases the lock."""
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    fd = os.open(os.path.join(STATE_DIR, 'lock'), os.O_RDWR | os.O_CREAT, 0o600)
    deadline = time.time() + wait
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.time() > deadline:
                os.close(fd)
                raise Refused('Another network change is still being made. Try again in a minute.')
            time.sleep(0.5)


def main(argv):
    try:
        fd = lock()
    except (Refused, OSError) as e:
        return {'ok': False, 'error': str(e)[:300]}
    try:
        return _main(argv)
    finally:
        os.close(fd)


def _main(argv):
    try:
        invoked_by_sudo = 'SUDO_USER' in os.environ
        if argv and not invoked_by_sudo:
            if argv[0] == '--revert':
                return do_revert()
            if argv[0] == '--boot-check':
                # A change that was never confirmed must not survive a reboot.
                return do_revert()
        if argv:
            raise Refused('pilink-network takes no arguments when run through sudo.')
        req = read_request()
        action = req.get('action')
        if action == 'status':
            return do_status()
        if action == 'apply':
            return do_apply(req)
        if action == 'confirm':
            return do_confirm()
        if action == 'revert':
            return do_revert()
        raise Refused('Unknown network action.')
    except Refused as e:
        out = {'ok': False, 'error': str(e)}
        if e.code:
            out['code'] = e.code
        return out
    except Exception as e:      # never leak a traceback as the only explanation
        return {'ok': False, 'error': f'{type(e).__name__}: {e}'[:300]}


if __name__ == '__main__':
    result = main(sys.argv[1:])
    print(json.dumps(result))
    sys.exit(0 if result.get('ok') else 1)
