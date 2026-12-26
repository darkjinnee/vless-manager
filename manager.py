#!/usr/bin/env python3
"""Manage IPv4 TCP redirection for local Docker Swarm tasks on Ubuntu."""

import argparse
import getpass
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid
import warnings
from copy import deepcopy
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

VERSION = '1.1.0'
ROOT = Path('/etc/vless-manager')
STATE = ROOT / 'config.json'
LIVE = Path('/run/vless-manager')
UNIT = 'vless-manager.service'
BIN = '/usr/local/sbin/vless-manager'
SING_BOX = '/usr/bin/sing-box'
TABLE = 'vless_manager'
PORT = 15679
NETWORK = 'docker_gwbridge'


def run(*args, data=None, quiet=False):
    result = subprocess.run(args, text=True, input=data, capture_output=True, timeout=40)
    if result.returncode:
        detail = 'check configuration' if quiet else result.stderr.strip()
        raise ValueError(f'{args[0]} failed: {detail}')
    return result.stdout.strip()


def save(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, mode='w', delete=False) as file:
        tmp = Path(file.name)
        try:
            json.dump(data, file, indent=2)
            file.flush()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def load(path=STATE):
    if path == STATE and not path.exists():
        return dict(profiles={}, assignments={}, bypass=[])
    return json.loads(path.read_text())


def domain(value):
    name = value.strip().removesuffix('.').encode('idna').decode().lower()
    labels = name.split('.')
    if (len(name) > 253 or labels[-1].isdigit()
            or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                   for label in labels)):
        raise ValueError('Use exact hostnames without URLs, ports, IPs or wildcards.')
    return name


def hosts(text):
    return list(dict.fromkeys(domain(item) for item in text.split(',')))


def parse(text):
    url = urlsplit(text)
    params = parse_qs(url.query)
    if any(len(values) != 1 for values in params.values()):
        raise ValueError('Duplicate URL parameter')
    options = {key: values[0] for key, values in params.items()}
    path = options.get('path', '/')
    host = url.hostname
    if (url.scheme != 'vless' or not host or not url.port or url.password is not None
            or options.get('type') != 'ws' or options.get('security') != 'tls'
            or options.get('flow') or options.get('encryption', 'none') != 'none'
            or not path.startswith('/') or any(not v.isprintable() for v in options.values())):
        raise ValueError('Expected VLESS over WebSocket and TLS')

    tls = dict(enabled=True, server_name=options.get('sni', host))
    if 'fp' in options:
        tls['utls'] = dict(enabled=True, fingerprint=options['fp'])
    if 'alpn' in options:
        tls['alpn'] = options['alpn'].split(',')
    transport = dict(type='ws', path=path, headers={'Host': options.get('host', host)})
    proxy = dict(type='vless', server=host, server_port=url.port,
                 uuid=str(uuid.UUID(url.username or '')), tls=tls, transport=transport)
    try:
        ipaddress.ip_address(host)
    except ValueError:
        proxy['server'] = domain(host)
        proxy['domain_resolver'] = dict(server='local', strategy='ipv4_only')
    return proxy


def network():
    info = json.loads(run('docker', 'network', 'inspect', NETWORK))[0]
    if info['Driver'] != 'bridge':
        raise ValueError('Expected a Docker bridge network')
    addresses = (ipaddress.ip_address(c['Gateway']) for c in info['IPAM']['Config']
                 if c.get('Gateway'))
    gateways = {str(addr) for addr in addresses if addr.version == 4}
    if len(gateways) != 1:
        raise ValueError(f'Expected one IPv4 gateway on {NETWORK}')
    gateway = gateways.pop()
    devices = json.loads(run('ip', '-j', '-4', 'addr', 'show'))
    matches = [dev['ifname'] for dev in devices
               if any(a.get('local') == gateway for a in dev.get('addr_info', []))]
    if len(matches) != 1:
        raise ValueError(f'Cannot identify the host interface for {gateway}')
    return gateway, matches[0]


def discover(gateway):
    fmt = '{{.State.Pid}} {{.Name}} {{json (index .Config.Labels "com.docker.swarm.service.name")}}'
    rows = {}
    seen = set()
    for cid in run('docker', 'ps', '--no-trunc', '-q').split():
        row = run('docker', 'inspect', '--type', 'container', '-f', fmt, cid)
        pid, name, label = row.split(maxsplit=2)
        service = json.loads(label)
        key = f'service/{service}' if service else 'container/' + name.lstrip('/')
        if not pid.isdecimal() or int(pid) <= 1:
            raise ValueError('Docker tasks changed. Retry.')

        ns = ['nsenter', '-t', pid, '-n', '--', 'ip', '-j']
        try:
            route = json.loads(run(*ns, '-4', 'route', 'get', '1.1.1.1'))[0]
        except ValueError as exc:
            if 'Network is unreachable' in str(exc):
                continue
            raise
        if route.get('gateway') != gateway:
            continue
        ip = str(ipaddress.IPv4Address(route['prefsrc']))
        link = json.loads(run(*ns, 'link', 'show', 'dev', route['dev']))[0]
        mac = link['address'].lower()
        if not re.fullmatch(r'(?:[a-f0-9]{2}:){5}[a-f0-9]{2}', mac):
            raise ValueError('Invalid link address')
        if ip in seen:
            raise ValueError(f'Shared network namespace at {ip}. Cannot select independently.')
        seen.add(ip)
        rows.setdefault(key, []).append([ip, mac])
    return {key: sorted(rows[key]) for key in sorted(rows)}


def snapshot(cfg, rows):
    return {name: dict(profile=cfg['assignments'][name], endpoints=endpoints)
            for name, endpoints in rows.items() if name in cfg['assignments']}


def generate(cfg, mapping, gateway):
    rules = []
    if cfg['bypass']:
        rules.append(dict(action='sniff', timeout='500ms'))
        rules.append(dict(domain=cfg['bypass'], action='route', outbound='direct'))

    sources = {}
    for entry in mapping.values():
        addresses = sources.setdefault(entry['profile'], [])
        addresses.extend(f'{ip}/32' for ip, _ in entry['endpoints'])

    outbounds = [dict(type='direct', tag='direct')]
    for name, addresses in sorted(sources.items()):
        tag = f'vpn-{name}'
        outbounds.append(dict(cfg['profiles'][name], tag=tag))
        rules.append(dict(source_ip_cidr=addresses, action='route', outbound=tag))

    return dict(
        log=dict(level='warn'),
        dns=dict(servers=[dict(type='local', tag='local')]),
        inbounds=[dict(type='redirect', tag='docker', listen=gateway, listen_port=PORT)],
        outbounds=outbounds,
        route=dict(default_domain_resolver='local', rules=rules, final='direct'),
    )


def nft(mapping, bridge, table=TABLE):
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', bridge):
        raise ValueError('Invalid Docker bridge name')
    # Refuse to merge rules into a table created by another process.
    lines = [
        f'create table ip {table}',
        f'table ip {table} {{',
        ' chain select_vpn {',
        '  type nat hook prerouting priority -110; policy accept;',
        f'  iifname != "{bridge}" return',
        '  ct direction reply return',
        '  meta mark != 0 return',
        '  fib daddr type local return',
        '  ip daddr { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, '
        '169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/3 } return',
        '  tcp dport 53 return',
    ]
    for entry in mapping.values():
        for ip, mac in entry['endpoints']:
            lines.append(f'  ip saddr {ip} ether saddr {mac} meta l4proto tcp '
                         f'counter redirect to :{PORT}')
    return '\n'.join(lines + [' }', '}', ''])


def table_exists():
    return f'table ip {TABLE}' in run('nft', 'list', 'tables').splitlines()


def validate(path, config):
    save(path, config)
    run(SING_BOX, 'check', '-c', str(path), quiet=True)


def ready_snapshot(cfg, timeout=40):
    """Wait for two matching inventories, without monitoring after startup."""
    deadline = time.monotonic() + timeout
    previous = None
    while True:
        gateway, bridge = network()
        mapping = snapshot(cfg, discover(gateway))
        sample = (gateway, bridge, mapping)
        missing = cfg['assignments'].keys() - mapping.keys()
        if sample == previous:
            if not missing:
                return sample
            if time.monotonic() >= deadline:
                if not mapping:
                    raise ValueError('No assigned Docker tasks online: ' + ', '.join(sorted(missing)))
                print('Offline assignments skipped: ' + ', '.join(sorted(missing)), flush=True)
                return sample
        if time.monotonic() >= deadline:
            raise ValueError('Docker task inventory did not stabilize.')
        if previous is None and missing:
            print('Waiting for Docker tasks: ' + ', '.join(sorted(missing)), flush=True)
        previous = sample
        time.sleep(2)


def pre():
    if (LIVE / 'table').exists() or table_exists():
        raise ValueError(f'Check existing nftables table ip {TABLE} before starting')
    if run('ss', '-Hlnt', 'sport', '=', f':{PORT}'):
        raise ValueError(f'TCP port {PORT} is busy')
    cfg = load()
    gateway, bridge, mapping = ready_snapshot(cfg)
    validate(LIVE / 'sing-box.json', generate(cfg, mapping, gateway))
    run('nft', '-c', '-f', '-', data=nft(mapping, bridge))
    save(LIVE / 'network.json', [gateway, bridge])
    save(LIVE / 'mapping.json', mapping)


def current(cfg, gateway, bridge, mapping):
    return ([gateway, bridge] == load(LIVE / 'network.json')
            and mapping == load(LIVE / 'mapping.json')
            and generate(cfg, mapping, gateway) == load(LIVE / 'sing-box.json'))


def post():
    gateway, bridge = network()
    for _ in range(50):
        sockets = run('ss', '-Hlnt', 'sport', '=', f':{PORT}')
        if f'{gateway}:{PORT}' in sockets.split():
            break
        time.sleep(0.1)
    else:
        raise ValueError('TCP REDIRECT listener not ready')

    cfg = load()
    mapping = snapshot(cfg, discover(gateway))
    if not current(cfg, gateway, bridge, mapping):
        raise ValueError('Configuration or Docker tasks changed during startup. Retry.')
    run('nft', '-f', '-', data=nft(mapping, bridge))
    (LIVE / 'table').touch()


def cleanup():
    flag = LIVE / 'table'
    if flag.exists():
        if table_exists():
            run('nft', 'delete', 'table', 'ip', TABLE)
        flag.unlink()
    for filename in ('mapping.json', 'sing-box.json', 'network.json'):
        (LIVE / filename).unlink(missing_ok=True)


SERVICE = f"""[Unit]
Description=VLESS Manager for Docker IPv4
After=docker.service network-online.target
Wants=network-online.target
Requires=docker.service
PartOf=docker.service
StartLimitIntervalSec=600
StartLimitBurst=3

[Service]
Type=simple
UMask=0077
RuntimeDirectory=vless-manager
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
WorkingDirectory={LIVE}
ExecStartPre={BIN} pre
ExecStart={SING_BOX} run -c {LIVE}/sing-box.json
ExecStartPost={BIN} post
ExecStopPost={BIN} cleanup
TimeoutStartSec=120
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
"""


def confirm(prompt):
    return input(prompt + ' [y/N] ').strip().lower() == 'y'


def apt(*args):
    subprocess.run(['apt-get', *args], check=True)


def add_repository():
    folder = Path('/etc/apt/sources.list.d')
    sources = [Path('/etc/apt/sources.list'), *folder.glob('*.list'), *folder.glob('*.sources')]
    if any(p.is_file() and 'packages.sagernet.org/deb' in p.read_text() for p in sources):
        return
    key = '/etc/apt/keyrings/sagernet.asc'
    run('install', '-d', '-m', '755', '/etc/apt/keyrings')
    with tempfile.TemporaryDirectory() as tmp:
        run('curl', '-fsS', 'https://packages.sagernet.org/gpg.key', '-o', tmp + '/key')
        run('install', '-m', '644', tmp + '/key', key)
        source = Path(tmp) / 'repo'
        source.write_text('Types: deb\nURIs: https://packages.sagernet.org/deb/\n'
                          f'Suites: *\nComponents: *\nSigned-By: {key}\n')
        run('install', '-m', '644', str(source), str(folder / 'sagernet.sources'))
    apt('update')


def install():
    if not Path('/run/systemd/system').exists():
        raise ValueError('Run on the Ubuntu host, outside the container.')
    unit = Path('/etc/systemd/system') / UNIT
    if unit.exists() and 'Description=VLESS Manager for Docker IPv4' not in unit.read_text():
        raise ValueError('Unit name already taken.')
    override = unit.parent / (UNIT + '.d') / 'boot-test.conf'
    if override.exists():
        raise ValueError(f'Stop the service and move {override} out of the unit directory first.')
    if active():
        raise ValueError('Stop the running VPN with option 7 before upgrading.')
    if not confirm('Install dependencies, sing-box and a dedicated systemd unit?'):
        return
    apt('update')
    apt('install', '-y', '--no-install-recommends', 'curl', 'ca-certificates',
        'iproute2', 'nftables', 'util-linux')
    if not Path(SING_BOX).exists():
        add_repository()
        apt('install', '-y', 'sing-box')
    script = Path(__file__).resolve()
    if script != Path(BIN):
        run('install', '-m', '700', str(script), BIN)
    unit.write_text(SERVICE)
    unit.chmod(0o644)
    run('systemctl', 'daemon-reload')
    print(run(SING_BOX, 'version'))
    print(f'VLESS Manager {VERSION} installed. Use sudo vless-manager.')


def select_items(items, prompt):
    text = input(prompt).strip()
    if not text:
        return []
    parts = [part.strip() for part in text.split(',')]
    if not all(part.isdecimal() and 1 <= int(part) <= len(items) for part in parts):
        raise ValueError('Unknown ID. No changes made.')
    return list(dict.fromkeys(items[int(part) - 1] for part in parts))


def profiles(cfg):
    names = sorted(cfg['profiles'])
    assigned = cfg['assignments']
    for index, name in enumerate(names, 1):
        count = sum(value == name for value in assigned.values())
        print(f'{index:2}  {name} ({count} assigned)')
    action = input('1. Add or update profile   2. Delete profile   0. Back\nSelect: ').strip()
    if action in ('', '0'):
        return
    if action == '2':
        if not names:
            print('No profiles to delete.')
            return
        selected = select_items(names, 'Profile ID (Enter to cancel): ')
        if not selected:
            return
        if len(selected) != 1:
            raise ValueError('Select one profile at a time.')
        name = selected[0]
        affected = sorted(key for key, value in assigned.items() if value == name)
        print(f'Delete profile "{name}" and its stored credentials.')
        for key in affected:
            print(f'  {key} -> DIRECT')
        if affected:
            print('All replicas of these services will use direct access, including future tasks.')
        if confirm('Delete this profile and clear these assignments?'):
            for key in affected:
                del assigned[key]
            del cfg['profiles'][name]
        return
    if action != '1':
        raise ValueError('Unknown option.')
    name = input('Profile name (Enter to cancel): ').strip()
    if not name:
        return
    if name in names and not confirm(f'Replace credentials for "{name}"?'):
        return
    if name.upper() == 'DIRECT' or not re.fullmatch(r'\w[\w-]{0,39}', name, re.ASCII):
        raise ValueError('Invalid profile name')
    with warnings.catch_warnings():
        warnings.simplefilter('error', getpass.GetPassWarning)
        try:
            cfg['profiles'][name] = parse(getpass.getpass('VLESS URL (WS + TLS): ').strip())
        except ValueError:
            raise ValueError('Unsupported or invalid VLESS URL') from None


def display(cfg, rows, applied=None):
    keys = sorted(set(rows) | set(cfg['assignments']) | set(applied or {}))
    live_header = 'APPLIED             ' if applied is not None else ''
    print(f' ID  SERVICE / CONTAINER                 SAVED               {live_header}IPv4')
    for index, key in enumerate(keys, 1):
        ips = ', '.join(ip for ip, _ in rows.get(key, []))
        profile = cfg['assignments'].get(key, 'DIRECT')
        live = ''
        if applied is not None:
            entry = applied.get(key)
            route = entry['profile'] if entry else 'DIRECT'
            if entry and entry['endpoints'] != rows.get(key):
                route += ' (stale)'
            live = f'{route:19} '
        print(f"{index:3}  {key:35} {profile:19} {live}{ips or 'offline'}")
    return keys


def assign(cfg):
    gateway, _ = network()
    keys = display(cfg, discover(gateway))
    selected = select_items(keys, 'IDs separated by commas (Enter to cancel): ')
    if not selected:
        return
    print(' 0  Disable VPN (DIRECT)')
    names = sorted(cfg['profiles'])
    for index, name in enumerate(names, 1):
        print(f'{index:2}  {name}')
    choice = input('Select route number (Enter to cancel): ').strip()
    if not choice:
        return
    if choice == '-':
        choice = '0'
    if not choice.isdecimal():
        raise ValueError('Unknown route number')
    route = int(choice)
    if route > len(names):
        raise ValueError('Unknown route number')
    for key in selected:
        if route == 0:
            cfg['assignments'].pop(key, None)
        else:
            cfg['assignments'][key] = names[route - 1]


def bypass(cfg):
    current_hosts = cfg['bypass']
    for index, host in enumerate(current_hosts, 1):
        print(f'{index:2}  {host}')
    action = input('1. Add hosts   2. Remove hosts   3. Clear all   0. Back\nSelect: ').strip()
    if action in ('', '0'):
        return
    if action == '1':
        text = input('Hostnames separated by commas (Enter to cancel): ').strip()
        if text:
            cfg['bypass'] = list(dict.fromkeys(current_hosts + hosts(text)))
        return
    if action not in ('2', '3'):
        raise ValueError('Unknown option.')
    if not current_hosts:
        print('The bypass list is empty.')
        return
    removed = current_hosts
    if action == '2':
        removed = select_items(current_hosts, 'Host IDs separated by commas (Enter to cancel): ')
    if removed and confirm('Remove from bypass list: ' + ', '.join(removed) + '?'):
        cfg['bypass'] = [host for host in current_hosts if host not in removed]


def active():
    return subprocess.run(['systemctl', 'is-active', '--quiet', UNIT]).returncode == 0


def status(cfg):
    print(run('systemctl', 'show', UNIT, '-p', 'ActiveState,UnitFileState,Result'))
    gateway, bridge = network()
    rows = discover(gateway)
    running = active()
    installed = running and table_exists()
    display(cfg, rows, load(LIVE / 'mapping.json') if installed else {})
    if running:
        if not installed:
            print('Routing table missing. Use option 5 to restore the rules.')
            return
        if not current(cfg, gateway, bridge, snapshot(cfg, rows)):
            print('OUT OF SYNC: use option 5.')
        print(run('nft', 'list', 'table', 'ip', TABLE))


def apply(cfg, start, *, pending=None, restart=False):
    gateway, bridge = network()
    rows = discover(gateway)
    mapping = snapshot(cfg, rows)
    running = active()
    if restart and not running:
        raise ValueError('VPN is stopped. Use option 6 to start it.')
    old = load(LIVE / 'mapping.json') if running and table_exists() else {}
    display(cfg, rows, old)
    if pending is not None:
        if not running:
            raise ValueError('Service state changed. No changes saved. Retry.')
        removed = pending['profiles'].keys() - cfg['profiles'].keys()
        if removed and table_exists() and not any(entry['profile'] in removed for entry in old.values()):
            commit(pending, cfg)
            print('Deleted profile was not active. Live connections unchanged.')
            return
        print('Saving will apply all pending settings. Existing connections may break.')
        if not mapping:
            if not confirm('No assigned tasks online. Save and stop VPN?'):
                print('Cancelled. No changes saved.')
                return
            commit(pending, cfg)
            run('systemctl', 'stop', UNIT)
            print('VPN stopped. Boot settings unchanged.')
            return
    if not cfg['assignments']:
        if not running:
            print('No VPN assignments. Use option 3 to select containers.')
        elif not confirm('No assignments left. Stop VPN and remove its rules?'):
            print('Live rules unchanged. Use option 5 to apply saved settings.')
        elif load() != cfg:
            raise ValueError('Settings changed. Review again.')
        else:
            stop()
        return
    print('Bypass:', ', '.join(cfg['bypass']) or '-')
    print(f'IPv4 TCP REDIRECT via {bridge} -> {gateway}:{PORT}. UDP and DNS stay direct.')
    print(nft(mapping, bridge))
    if not running and not start:
        print('Preview only. Start VPN to apply.')
        return
    if not running and not mapping:
        raise ValueError('No assigned local containers are online.')

    # Check under a temporary table name while the live rules still exist.
    run('nft', '-c', '-f', '-', data=nft(mapping, bridge, 'vm_check_' + uuid.uuid4().hex))
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        validate(Path(tmp) / 'check.json', generate(cfg, mapping, gateway))
    verb = 'Restart' if running else 'Start'
    if pending is not None:
        verb = 'Save and restart'
    if not confirm(f'{verb} VPN and apply assignments? Existing connections may break.'):
        print('Cancelled. No changes saved.' if pending is not None else 'Live rules unchanged.')
        return
    if ((pending if pending is not None else cfg) != load() or network() != (gateway, bridge)
            or snapshot(cfg, discover(gateway)) != mapping):
        raise ValueError('Configuration or task addresses changed. Review again.')
    if pending is not None:
        commit(pending, cfg)
    # Do not count manual syncs against systemd's automatic restart budget.
    if running:
        run('systemctl', 'reset-failed', UNIT)
    subprocess.run(['systemctl', 'restart', UNIT], check=True)
    if start and confirm('Enable autostart on boot?'):
        run('systemctl', 'enable', UNIT)
    print('Service started. Check counters with option 8 and verify the external IP separately.')


def stop():
    run('systemctl', 'stop', UNIT)
    if confirm('Disable autostart?'):
        run('systemctl', 'disable', UNIT)
    print('VPN stopped.')


MENU = f"""
VLESS Manager {VERSION} | Ubuntu
1. Install or update VLESS Manager
2. Manage VLESS profiles
3. Manage containers
4. Manage bypass hosts
5. Sync routing rules
6. Start VPN
7. Stop VPN
8. Status
9. Restart VPN
0. Exit"""


def commit(original, cfg):
    if load() != original:
        raise ValueError('Settings changed in another session. Retry.')
    save(STATE, cfg)
    print('Settings saved.')


def menu():
    editors = {'2': profiles, '3': assign, '4': bypass}
    while True:
        print(MENU)
        option = input('Select: ').strip()
        try:
            if option == '0':
                return
            if option == '1':
                install()
            elif option in editors:
                original = load()
                cfg = deepcopy(original)
                editors[option](cfg)
                if cfg != original:
                    removed = original['profiles'].keys() - cfg['profiles'].keys()
                    if active() and (removed or option == '4'):
                        apply(cfg, start=False, pending=original)
                    else:
                        commit(original, cfg)
                        if option == '3' and active():
                            apply(cfg, start=False)
                        else:
                            print('Use Sync or Start to apply.')
            elif option in ('5', '6'):
                apply(load(), start=option == '6')
            elif option == '7':
                stop()
            elif option == '8':
                status(load())
            elif option == '9':
                apply(load(), start=False, restart=True)
            else:
                print('Unknown option.')
        except (ValueError, KeyError, IndexError, OSError, subprocess.SubprocessError,
                getpass.GetPassWarning) as err:
            print('Error:', err)


def main():
    if os.geteuid() != 0 or sys.platform != 'linux':
        sys.exit('Run as root on Ubuntu Linux.')
    os.environ.update(PATH='/usr/sbin:/usr/bin:/sbin:/bin', LC_ALL='C',
                      DOCKER_HOST='unix:///var/run/docker.sock')
    os.environ.pop('DOCKER_CONTEXT', None)
    os.umask(0o077)
    ROOT.mkdir(mode=0o700, exist_ok=True)
    if ROOT.is_symlink() or ROOT.stat().st_uid or ROOT.stat().st_mode & 0o077:
        sys.exit('Configuration directory must be private and root-owned (0700).')

    actions = {'menu': menu, 'pre': pre, 'post': post, 'cleanup': cleanup}
    parser = argparse.ArgumentParser()
    parser.add_argument('--version', action='version', version=f'VLESS Manager {VERSION}')
    parser.add_argument('action', nargs='?', default='menu', choices=actions)
    action = parser.parse_args().action
    if action != 'menu' and not os.getenv('INVOCATION_ID'):
        sys.exit('Internal systemd action.')
    actions[action]()


if __name__ == '__main__':
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        sys.exit(1)
