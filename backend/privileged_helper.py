#!/usr/bin/env python3
"""
Vitorius Firewall - Strict Allowlisted Privileged Helper
Executes structured JSON firewall operations using argv lists (`shell=False`),
eliminating arbitrary `bash -c` execution when paired with Polkit (`com.v.firewall.policy`).
"""

import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile

_ZONE_RE = re.compile(r'^[A-Za-z0-9_.-]{1,64}$')
_SVC_RE = re.compile(r'^[A-Za-z0-9_.-]{1,64}$')
_PORT_RE = re.compile(r'^\d{1,5}(?:-\d{1,5})?$')
_PROTO_SET = {'tcp', 'udp', 'sctp', 'dccp'}
_IPSET_RE = re.compile(r'^vfw_geo_[A-Z]{2}$')
_PHOTON_TABLE_RE = re.compile(r'^vfw_photon_[a-z0-9_]{1,32}$')
_IFACE_RE = re.compile(r'^[A-Za-z0-9_.-]{1,15}$')
_FORBIDDEN_NFT_CHARS = set('`$\x00\\')
_ALLOWED_NFT_TOP_PREFIXES = (
    'add table inet ',
    'delete table inet ',
    'flush table inet ',
    'table inet ',
)


def _validate_ip(val: str) -> str:
    s = str(val).strip()
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        net = ipaddress.ip_network(s, strict=False)
        return str(net)


def _validate_port(val: str) -> str:
    s = str(val).strip()
    if not _PORT_RE.fullmatch(s):
        raise ValueError(f'Invalid port specification: {val}')
    if '-' in s:
        lo_s, hi_s = s.split('-', 1)
        lo, hi = int(lo_s), int(hi_s)
        if not (1 <= lo <= hi <= 65535):
            raise ValueError(f'Invalid port range: {val}')
    else:
        p = int(s)
        if not (1 <= p <= 65535):
            raise ValueError(f'Invalid port number: {val}')
    return s


def build_argv_for_op(op: dict) -> list[tuple[list[str], bool]]:
    """Validate a single operation dict and return a list of (argv, best_effort) tuples."""
    action = op.get('action', '')
    cmds: list[tuple[list[str], bool]] = []

    if action == 'start_firewalld':
        cmds.append((['systemctl', 'start', 'firewalld'], True))
    elif action == 'reload':
        cmds.append((['firewall-cmd', '--reload'], False))
    elif action == 'panic_on':
        cmds.append((['firewall-cmd', '--panic-on'], False))
    elif action == 'panic_off':
        cmds.append((['firewall-cmd', '--panic-off'], False))
    elif action == 'set_default_zone':
        zone = op['zone']
        if not _ZONE_RE.fullmatch(zone):
            raise ValueError(f'Invalid zone: {zone}')
        cmds.append((['firewall-cmd', f'--set-default-zone={zone}'], False))
    elif action == 'set_log_denied':
        val = str(op.get('value', 'off'))
        if val not in ('all', 'unicast', 'broadcast', 'multicast', 'off'):
            raise ValueError(f'Invalid log-denied value: {val}')
        cmds.append((['firewall-cmd', f'--set-log-denied={val}'], False))
    elif action in ('add_service', 'remove_service'):
        zone, svc = op['zone'], op['service']
        if not _ZONE_RE.fullmatch(zone) or not _SVC_RE.fullmatch(svc):
            raise ValueError('Invalid zone or service')
        flag = '--add-service' if action == 'add_service' else '--remove-service'
        be = (action == 'remove_service')
        cmds.append((['firewall-cmd', f'--zone={zone}', f'{flag}={svc}'], be))
        if op.get('permanent', True):
            cmds.append((['firewall-cmd', '--permanent', f'--zone={zone}', f'{flag}={svc}'], False))
    elif action in ('add_port', 'remove_port'):
        zone, proto = op['zone'], op.get('protocol', 'tcp')
        port = _validate_port(str(op['port']))
        if not _ZONE_RE.fullmatch(zone) or proto not in _PROTO_SET:
            raise ValueError('Invalid port specification')
        flag = '--add-port' if action == 'add_port' else '--remove-port'
        be = (action == 'remove_port')
        cmds.append((['firewall-cmd', f'--zone={zone}', f'{flag}={port}/{proto}'], be))
        if op.get('permanent', True):
            cmds.append((['firewall-cmd', '--permanent', f'--zone={zone}', f'{flag}={port}/{proto}'], False))
    elif action in ('add_rich_rule', 'remove_rich_rule'):
        zone, rule = op['zone'], str(op['rule']).strip()
        if not _ZONE_RE.fullmatch(zone) or not rule.startswith('rule ') or '\n' in rule or '\r' in rule or '\x00' in rule:
            raise ValueError('Invalid rich rule')
        flag = '--add-rich-rule' if action == 'add_rich_rule' else '--remove-rich-rule'
        be = (action == 'remove_rich_rule')
        cmds.append((['firewall-cmd', f'--zone={zone}', f'{flag}={rule}'], be))
        if op.get('permanent', True):
            cmds.append((['firewall-cmd', '--permanent', f'--zone={zone}', f'{flag}={rule}'], False))
    elif action in ('add_masquerade', 'remove_masquerade'):
        zone = op['zone']
        if not _ZONE_RE.fullmatch(zone):
            raise ValueError('Invalid zone')
        flag = '--add-masquerade' if action == 'add_masquerade' else '--remove-masquerade'
        be = (action == 'remove_masquerade')
        cmds.append((['firewall-cmd', f'--zone={zone}', flag], be))
        if op.get('permanent', True):
            cmds.append((['firewall-cmd', '--permanent', f'--zone={zone}', flag], False))
    elif action in ('add_icmp_block', 'remove_icmp_block'):
        zone, icmp = op['zone'], op['icmp_type']
        if not _ZONE_RE.fullmatch(zone) or not _SVC_RE.fullmatch(icmp):
            raise ValueError('Invalid zone or icmp type')
        flag = '--add-icmp-block' if action == 'add_icmp_block' else '--remove-icmp-block'
        be = (action == 'remove_icmp_block')
        cmds.append((['firewall-cmd', f'--zone={zone}', f'{flag}={icmp}'], be))
        if op.get('permanent', True):
            cmds.append((['firewall-cmd', '--permanent', f'--zone={zone}', f'{flag}={icmp}'], False))
    elif action in ('add_icmp_block_inversion', 'remove_icmp_block_inversion'):
        zone = op['zone']
        if not _ZONE_RE.fullmatch(zone):
            raise ValueError('Invalid zone')
        flag = '--add-icmp-block-inversion' if action == 'add_icmp_block_inversion' else '--remove-icmp-block-inversion'
        cmds.append((['firewall-cmd', '--permanent', f'--zone={zone}', flag], False))
    elif action in ('block_ip', 'unblock_ip'):
        zone, ip = op['zone'], _validate_ip(str(op['ip']))
        if not _ZONE_RE.fullmatch(zone):
            raise ValueError('Invalid zone')
        ver = ipaddress.ip_network(ip, strict=False).version
        family = 'ipv6' if ver == 6 else 'ipv4'
        rich_flag = '--add-rich-rule' if action == 'block_ip' else '--remove-rich-rule'
        dir_flag = '--add-rule' if action == 'block_ip' else '--remove-rule'
        if action == 'block_ip':
            cmds.append((['ss', '-K', 'dst', ip], True))
        for target in ('source', 'destination'):
            rule = f'rule family="{family}" {target} address="{ip}" reject'
            cmds.append((['firewall-cmd', f'--zone={zone}', f'{rich_flag}={rule}'], True))
            cmds.append((['firewall-cmd', '--permanent', f'--zone={zone}', f'{rich_flag}={rule}'], True))
        cmds.append((['firewall-cmd', '--direct', dir_flag, family, 'filter', 'OUTPUT', '0', '-d', ip, '-j', 'REJECT'], True))
        cmds.append((['firewall-cmd', '--permanent', '--direct', dir_flag, family, 'filter', 'OUTPUT', '0', '-d', ip, '-j', 'REJECT'], True))
        cmds.append((['firewall-cmd', '--direct', dir_flag, family, 'filter', 'INPUT', '0', '-s', ip, '-j', 'REJECT'], True))
        cmds.append((['firewall-cmd', '--permanent', '--direct', dir_flag, family, 'filter', 'INPUT', '0', '-s', ip, '-j', 'REJECT'], True))
    elif action in ('new_ipset', 'delete_ipset', 'ipset_add_file'):
        ipset = op['ipset']
        if not _IPSET_RE.fullmatch(ipset):
            raise ValueError('Invalid ipset name')
        if action == 'new_ipset':
            cmds.append((['firewall-cmd', '--permanent', f'--new-ipset={ipset}', '--type=hash:net'], True))
        elif action == 'delete_ipset':
            cmds.append((['firewall-cmd', '--permanent', f'--delete-ipset={ipset}'], True))
        else:
            fpath = os.path.realpath(str(op['file']))
            if not fpath.endswith('.txt') or not os.path.isfile(fpath):
                raise ValueError('Invalid ipset entry file')
            cmds.append((['firewall-cmd', '--permanent', f'--ipset={ipset}', f'--add-entries-from-file={fpath}'], True))
    elif action in ('add_forward_port', 'remove_forward_port'):
        zone = op['zone']
        proto = str(op.get('protocol', 'tcp')).strip().lower()
        port = _validate_port(str(op['port']))
        to_port = _validate_port(str(op['to_port']))
        to_addr = str(op.get('to_addr', '')).strip()
        if not _ZONE_RE.fullmatch(zone) or proto not in _PROTO_SET:
            raise ValueError('Invalid zone or protocol for forward port')
        fwd = f'port={port}:proto={proto}:toport={to_port}'
        if to_addr:
            fwd += f':toaddr={_validate_ip(to_addr)}'
        flag = '--add-forward-port' if action == 'add_forward_port' else '--remove-forward-port'
        be = (action == 'remove_forward_port')
        cmds.append((['firewall-cmd', f'--zone={zone}', f'{flag}={fwd}'], be))
        if op.get('permanent', True):
            cmds.append((['firewall-cmd', '--permanent', f'--zone={zone}', f'{flag}={fwd}'], be))
    elif action == 'nft_delete_photon':
        table = str(op.get('table', '')).strip()
        if not _PHOTON_TABLE_RE.fullmatch(table):
            raise ValueError(f'Invalid photon table name: {table}')
        cmds.append((['nft', 'delete', 'table', 'inet', table], True))
    elif action == 'tc_apply_attenuation':
        iface = str(op.get('iface', '')).strip()
        if not _IFACE_RE.fullmatch(iface):
            raise ValueError(f'Invalid interface name: {iface}')
        delay_ms = int(op.get('delay_ms', 80))
        loss_pct = float(op.get('loss_pct', 0.0))
        rate_kbps = int(op.get('rate_kbps', 0))
        if not (0 <= delay_ms <= 5000) or not (0.0 <= loss_pct <= 99.0) or not (0 <= rate_kbps <= 10_000_000):
            raise ValueError('Invalid tc attenuation parameters')
        cmds.append((['tc', 'qdisc', 'del', 'dev', iface, 'root'], True))
        if rate_kbps > 0:
            cmds.append((['tc', 'qdisc', 'replace', 'dev', iface, 'root', 'tbf',
                          'rate', f'{rate_kbps}kbit', 'burst', '32kbit', 'latency', '400ms'], False))
        elif delay_ms > 0 or loss_pct > 0:
            netem_argv = ['tc', 'qdisc', 'replace', 'dev', iface, 'root', 'netem']
            if delay_ms > 0:
                netem_argv.extend(['delay', f'{delay_ms}ms'])
            if loss_pct > 0:
                netem_argv.extend(['loss', f'{loss_pct:.1f}%'])
            cmds.append((netem_argv, False))
    elif action == 'tc_clear':
        iface = str(op.get('iface', '')).strip()
        if not _IFACE_RE.fullmatch(iface):
            raise ValueError(f'Invalid interface name: {iface}')
        cmds.append((['tc', 'qdisc', 'del', 'dev', iface, 'root'], True))
    else:
        raise ValueError(f'Unsupported action: {action}')

    return cmds


def _validate_photon_nft_script(table: str, script: str) -> str:
    """Validate that an nft script operates exclusively within `inet vfw_photon_*`."""
    if not _PHOTON_TABLE_RE.fullmatch(table):
        raise ValueError(f'Invalid photon table name: {table}')
    if not isinstance(script, str) or not script.strip() or len(script) > 65536:
        raise ValueError('Invalid photon nft script payload')
    if any(ch in _FORBIDDEN_NFT_CHARS for ch in script):
        raise ValueError('Forbidden character in nft script')

    depth = 0
    saw_table_def = False
    _CHAIN_OPEN_RE = re.compile(r'^chain\s+[A-Za-z0-9_]{1,48}\s*\{$')
    for raw_line in script.splitlines():
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        low = line.lower()
        if low.startswith(('include ', 'define ', 'redefine ', 'undefine ', 'flush ruleset')):
            raise ValueError(f'Disallowed nft directive: {line}')
        if depth == 0:
            if ';' in line:
                raise ValueError(f'Disallowed semicolon in top-level nft statement: {line}')
            if not any(line.startswith(p) for p in _ALLOWED_NFT_TOP_PREFIXES):
                raise ValueError(f'Disallowed top-level nft statement: {line}')
            if f'inet {table}' not in line:
                raise ValueError(f'nft statement must target inet {table}')
            if line == f'table inet {table} {{':
                saw_table_def = True
                depth = 1
                continue
            if '{' in line or '}' in line:
                raise ValueError(f'Unexpected brace in top-level nft statement: {line}')
            continue

        # Inside table/chain blocks
        if line == '}':
            depth -= 1
            if depth < 0:
                raise ValueError('Unbalanced braces in nft script')
            continue
        if '{' in line or '}' in line:
            if depth == 1 and _CHAIN_OPEN_RE.fullmatch(line):
                depth = 2
                continue
            # Allow inline set literals like `{ 22, 80, 443 }` or `{ tcp, udp }` inside a rule,
            # provided braces stay strictly balanced on that single rule line and depth remains 2.
            if depth == 2 and line.count('{') == line.count('}'):
                continue
            raise ValueError(f'Disallowed block nesting in nft line: {line}')

    if depth != 0 or not saw_table_def:
        raise ValueError('Incomplete or unbalanced photon nft table definition')
    return script


def execute_operations(payload: dict) -> tuple[bool, str]:
    ops = payload.get('operations', [])
    if not isinstance(ops, list):
        return False, 'operations must be a list'

    for op in ops:
        if isinstance(op, dict) and op.get('action') == 'nft_apply_photon':
            table = str(op.get('table', '')).strip()
            script = _validate_photon_nft_script(table, op.get('script', ''))
            # Best-effort delete of any pre-existing table so chains/hooks recreate cleanly
            try:
                subprocess.run(['nft', 'delete', 'table', 'inet', table], capture_output=True, text=True, timeout=10)
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
            tmp_path = None
            try:
                fd, tmp_path = tempfile.mkstemp(prefix='vfw_photon_', suffix='.nft')
                with os.fdopen(fd, 'w', encoding='utf-8') as f:
                    f.write(script)
                res = subprocess.run(['nft', '-f', tmp_path], capture_output=True, text=True, timeout=30)
                if res.returncode != 0:
                    return False, (res.stderr or res.stdout or 'nft -f failed').strip()
            finally:
                if tmp_path and os.path.exists(tmp_path):
                    try:
                        os.unlink(tmp_path)
                    except OSError:
                        pass
            continue

        cmds = build_argv_for_op(op)
        op_ignore = bool(op.get('ignore_errors', False))
        for argv, best_effort in cmds:
            try:
                res = subprocess.run(argv, capture_output=True, text=True, timeout=30)
            except (FileNotFoundError, subprocess.TimeoutExpired) as e:
                if best_effort or op_ignore:
                    continue
                return False, f'Command failed ({argv[0]}): {e}'
            if res.returncode != 0 and not (best_effort or op_ignore):
                return False, (res.stderr or res.stdout or f'Command failed: {argv[0]}').strip()
    return True, 'OK'


def main() -> int:
    try:
        data = json.load(sys.stdin)
        ok, msg = execute_operations(data)
        print(json.dumps({'ok': ok, 'message': msg}))
        return 0 if ok else 1
    except Exception as e:
        print(json.dumps({'ok': False, 'message': str(e)}))
        return 1


if __name__ == '__main__':
    sys.exit(main())
