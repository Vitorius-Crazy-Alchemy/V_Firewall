"""
Vitorius Firewall - Multidimensional Intrusion Detection System (IDS) & Forensic Ledger
Streams kernel denied-packet logs (`journalctl -k`), ingests Honeypot, Photonic MTP,
LineageGuard, and live socket telemetry into a persistent 5D forensic ledger, and
builds deterministic 3D cyber-city topology snapshots for interactive visualization.
"""

import csv
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import subprocess
import threading
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Callable, Optional

logger = logging.getLogger('vitorius.ids')

BASE_STORAGE = Path(__file__).resolve().parent.parent / '.storage'
try:
    DEFAULT_IDS_DIR = Path.home() / '.local' / 'share' / 'v-firewall' / 'ids'
    DEFAULT_IDS_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    DEFAULT_IDS_DIR = BASE_STORAGE / 'ids'

DEFAULT_FORENSIC_FILE = DEFAULT_IDS_DIR / 'ids_forensic.jsonl'

_SRC_RE = re.compile(r'\bSRC=([^\s]+)')
_DST_RE = re.compile(r'\bDST=([^\s]+)')
_IN_RE = re.compile(r'\bIN=([^\s]*)')
_OUT_RE = re.compile(r'\bOUT=([^\s]*)')
_MAC_RE = re.compile(r'\bMAC=([^\s]+)')
_LEN_RE = re.compile(r'\bLEN=(\d+)')
_TTL_RE = re.compile(r'\b(?:TTL|HOPLIMIT)=(\d+)')
_PROTO_RE = re.compile(r'\bPROTO=([^\s]+)')
_SPT_RE = re.compile(r'\bSPT=(\d+)')
_DPT_RE = re.compile(r'\bDPT=(\d+)')
_PREFIX_RE = re.compile(r'^([A-Za-z0-9_.-]+?(?:REJECT|DROP|DENY)[A-Za-z0-9_.-]*):?')
_TCP_FLAG_TOKENS = ('SYN', 'ACK', 'FIN', 'RST', 'PSH', 'URG', 'CWR', 'ECE')

_DENY_MARKERS = ('VitoriusFW_', 'FINAL_REJECT', 'STATE_INVALID_DROP', 'DROP', 'REJECT')

PORT_SERVICE_MAP = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
    67: 'DHCP', 68: 'DHCP', 80: 'HTTP', 110: 'POP3', 123: 'NTP',
    135: 'MSRPC', 137: 'NetBIOS', 138: 'NetBIOS', 139: 'SMB',
    143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 546: 'DHCPv6', 547: 'DHCPv6',
    587: 'SMTPS', 993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL',
    1900: 'SSDP', 3306: 'MySQL', 3389: 'RDP', 3702: 'WSD',
    5353: 'mDNS', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis',
    8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 8888: 'Tarpit',
    9090: 'Cockpit', 12022: 'Decoy-SSH', 12080: 'Decoy-HTTP',
    27017: 'MongoDB', 51820: 'WireGuard',
}

LAYER_COLORS = {
    'CORE': (0.0, 0.92, 1.0),         # Neon Cyan
    'SERVICE': (0.12, 0.85, 0.98),     # Electric Cyan-Blue
    'KERNEL': (1.0, 0.16, 0.42),       # Gibson Crimson/Magenta
    'HONEYPOT': (1.0, 0.74, 0.08),     # Amber Gold
    'PHOTONIC': (0.72, 0.18, 1.0),     # Ultraviolet
    'LINEAGE': (0.22, 1.0, 0.28),      # Acid Green
    'SOCKET': (0.28, 0.88, 0.62),      # Emerald Teal
}


def _normalize_ip(ip_str: str) -> str:
    s = str(ip_str or '').strip()
    if not s:
        return ''
    try:
        addr = ipaddress.ip_address(s)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            addr = addr.ipv4_mapped
        return str(addr)
    except ValueError:
        return s


def _is_multicast_or_broadcast(dst_ip: str, dst_port: int) -> bool:
    if dst_port in (5353, 1900, 3702, 5355):
        return True
    if not dst_ip:
        return False
    if dst_ip == '255.255.255.255' or dst_ip.endswith('.255'):
        return True
    try:
        addr = ipaddress.ip_address(dst_ip)
        return addr.is_multicast
    except ValueError:
        return False


def _compute_ip_sector(ip_str: str) -> tuple[float, float, float]:
    """Deterministically map an IP into a 3D cyber-city street block outside the core."""
    digest = hashlib.sha256(ip_str.encode('utf-8')).digest()
    ring_idx = 1 + (digest[0] % 3)  # Rings 1..3 (radius 7.5 .. 16.5)
    radius = 6.5 + ring_idx * 3.4
    slot_count = 10 + ring_idx * 6
    slot = int.from_bytes(digest[1:3], 'big') % slot_count
    angle = (2.0 * math.pi * slot) / slot_count + (ring_idx * 0.21)
    # Snap lightly onto grid avenues for crisp city-block alignment
    raw_x = math.cos(angle) * radius
    raw_z = math.sin(angle) * radius
    gx = round(raw_x / 1.5) * 1.5
    gz = round(raw_z / 1.5) * 1.5
    if abs(gx) < 4.5 and abs(gz) < 4.5:
        gx = 6.0 if gx >= 0 else -6.0
    return gx, gz, angle


@dataclass
class IdsForensicEvent:
    """Single multidimensional intrusion/probe record."""

    event_id: str
    timestamp: float
    iso_time: str
    layer: str
    classification: str
    severity: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str
    service: str
    in_iface: str = ""
    out_iface: str = ""
    mac: str = ""
    tcp_flags: list[str] = field(default_factory=list)
    ttl: int = 0
    pkt_len: int = 0
    threat_score: int = 15
    rule_marker: str = ""
    details: str = ""
    raw_log: str = ""
    is_multicast: bool = False
    simulated: bool = False
    dimensions: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            'event_id': self.event_id,
            'timestamp': self.timestamp,
            'iso_time': self.iso_time,
            'layer': self.layer,
            'classification': self.classification,
            'severity': self.severity,
            'src_ip': self.src_ip,
            'src_port': self.src_port,
            'dst_ip': self.dst_ip,
            'dst_port': self.dst_port,
            'protocol': self.protocol,
            'service': self.service,
            'in_iface': self.in_iface,
            'out_iface': self.out_iface,
            'mac': self.mac,
            'tcp_flags': list(self.tcp_flags),
            'ttl': self.ttl,
            'pkt_len': self.pkt_len,
            'threat_score': self.threat_score,
            'rule_marker': self.rule_marker,
            'details': self.details,
            'raw_log': self.raw_log,
            'is_multicast': self.is_multicast,
            'simulated': self.simulated,
            'dimensions': dict(self.dimensions),
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'IdsForensicEvent':
        return cls(
            event_id=str(data.get('event_id', '')),
            timestamp=float(data.get('timestamp', 0.0)),
            iso_time=str(data.get('iso_time', '')),
            layer=str(data.get('layer', 'KERNEL')),
            classification=str(data.get('classification', 'PROBE')),
            severity=str(data.get('severity', 'info')),
            src_ip=str(data.get('src_ip', '')),
            src_port=int(data.get('src_port', 0) or 0),
            dst_ip=str(data.get('dst_ip', '')),
            dst_port=int(data.get('dst_port', 0) or 0),
            protocol=str(data.get('protocol', 'PKT')),
            service=str(data.get('service', '')),
            in_iface=str(data.get('in_iface', '')),
            out_iface=str(data.get('out_iface', '')),
            mac=str(data.get('mac', '')),
            tcp_flags=list(data.get('tcp_flags', [])),
            ttl=int(data.get('ttl', 0) or 0),
            pkt_len=int(data.get('pkt_len', 0) or 0),
            threat_score=int(data.get('threat_score', 15) or 15),
            rule_marker=str(data.get('rule_marker', '')),
            details=str(data.get('details', '')),
            raw_log=str(data.get('raw_log', '')),
            is_multicast=bool(data.get('is_multicast', False)),
            simulated=bool(data.get('simulated', False)),
            dimensions=dict(data.get('dimensions', {})),
        )


def parse_kernel_packet_line(line: str, now: Optional[float] = None) -> Optional[IdsForensicEvent]:
    """Parse a netfilter/firewalld kernel log line into a full IdsForensicEvent."""
    if not line or not any(m in line for m in _DENY_MARKERS):
        return None
    if 'IN=' not in line and 'OUT=' not in line:
        return None

    src_m = _SRC_RE.search(line)
    if not src_m:
        return None
    src_ip = _normalize_ip(src_m.group(1))
    try:
        src_obj = ipaddress.ip_address(src_ip)
        if src_obj.is_loopback or src_obj.is_unspecified:
            return None
    except ValueError:
        if src_ip in ('127.0.0.1', '::1', '0.0.0.0', '::'):
            return None

    dst_m = _DST_RE.search(line)
    dst_ip = _normalize_ip(dst_m.group(1)) if dst_m else ''
    in_iface = _IN_RE.search(line).group(1) if _IN_RE.search(line) else ''
    out_iface = _OUT_RE.search(line).group(1) if _OUT_RE.search(line) else ''
    mac = _MAC_RE.search(line).group(1) if _MAC_RE.search(line) else ''
    pkt_len = int(_LEN_RE.search(line).group(1)) if _LEN_RE.search(line) else 0
    ttl = int(_TTL_RE.search(line).group(1)) if _TTL_RE.search(line) else 0
    proto_raw = _PROTO_RE.search(line).group(1).upper() if _PROTO_RE.search(line) else 'PKT'
    if proto_raw in ('IPV6-ICMP', '58'):
        proto = 'ICMPv6'
    else:
        proto = proto_raw
    spt = int(_SPT_RE.search(line).group(1)) if _SPT_RE.search(line) else 0
    dpt = int(_DPT_RE.search(line).group(1)) if _DPT_RE.search(line) else 0

    prefix_m = _PREFIX_RE.search(line.strip())
    rule_marker = prefix_m.group(1) if prefix_m else 'KERNEL_DENY'

    tokens = set(line.split())
    tcp_flags = [f for f in _TCP_FLAG_TOKENS if f in tokens] if proto == 'TCP' else []

    is_mcast = _is_multicast_or_broadcast(dst_ip, dpt)
    service = PORT_SERVICE_MAP.get(dpt, '')

    # Behavioral classification
    if is_mcast:
        classification = 'MULTICAST_DISCOVERY'
        severity = 'info'
        threat_score = 5
    elif proto == 'TCP':
        flag_set = set(tcp_flags)
        if {'FIN', 'PSH', 'URG'}.issubset(flag_set) or not flag_set or {'SYN', 'FIN'}.issubset(flag_set):
            classification = 'STEALTH_XMAS_NULL'
            severity = 'alert'
            threat_score = 45
        elif 'SYN' in flag_set and 'ACK' not in flag_set:
            classification = 'SYN_PROBE'
            severity = 'warning'
            threat_score = 20
        else:
            classification = 'TCP_PROBE'
            severity = 'warning'
            threat_score = 15
    elif proto == 'UDP':
        classification = 'UDP_PROBE'
        severity = 'warning'
        threat_score = 15
    elif 'ICMP' in proto:
        classification = 'ICMP_PROBE'
        severity = 'info'
        threat_score = 10
    else:
        classification = 'PACKET_PROBE'
        severity = 'warning'
        threat_score = 15

    ts = now if now is not None else time.time()
    iso_time = datetime.fromtimestamp(ts).isoformat(timespec='milliseconds')
    sx, sz, angle = _compute_ip_sector(src_ip)
    port_desc = f":{dpt} ({service})" if (dpt and service) else (f":{dpt}" if dpt else "")
    flags_desc = f" [{' '.join(tcp_flags)}]" if tcp_flags else ""
    details = (
        f"[{rule_marker}] {proto}{flags_desc} {src_ip}:{spt or '*'} → "
        f"{dst_ip or 'host'}{port_desc} on {in_iface or out_iface or 'if?'}"
    )

    return IdsForensicEvent(
        event_id=uuid.uuid4().hex[:10],
        timestamp=ts,
        iso_time=iso_time,
        layer='KERNEL',
        classification=classification,
        severity=severity,
        src_ip=src_ip,
        src_port=spt,
        dst_ip=dst_ip,
        dst_port=dpt,
        protocol=proto,
        service=service,
        in_iface=in_iface,
        out_iface=out_iface,
        mac=mac,
        tcp_flags=tcp_flags,
        ttl=ttl,
        pkt_len=pkt_len,
        threat_score=threat_score,
        rule_marker=rule_marker,
        details=details,
        raw_log=line.strip(),
        is_multicast=is_mcast,
        simulated=False,
        dimensions={
            'sector_x': sx,
            'sector_z': sz,
            'elevation_y': round(min(10.0, threat_score / 10.0), 2),
            'spectral_color': 'crimson' if not is_mcast else 'cyan',
            'vector_angle': round(angle, 3),
            'epoch_ts': int(ts),
        },
    )


class IdsForensicLedger:
    """Thread-safe persistent multidimensional IDS ledger and 3D city model generator."""

    def __init__(self, log_path: Optional[Path] = None, max_memory: int = 2500):
        self.log_path = Path(log_path) if log_path else DEFAULT_FORENSIC_FILE
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_memory = max_memory
        self._lock = threading.RLock()
        self._events: list[IdsForensicEvent] = []
        self._seen_raw_hashes: set[str] = set()
        self._load_existing()

    def _load_existing(self):
        with self._lock:
            if not self.log_path.is_file():
                return
            try:
                loaded: list[IdsForensicEvent] = []
                with open(self.log_path, 'r', encoding='utf-8') as f:
                    for line in f:
                        s = line.strip()
                        if not s:
                            continue
                        try:
                            ev = IdsForensicEvent.from_dict(json.loads(s))
                            loaded.append(ev)
                            if ev.raw_log:
                                self._seen_raw_hashes.add(hashlib.sha1(ev.raw_log.encode('utf-8')).hexdigest())
                        except Exception:
                            pass
                self._events = loaded[-self.max_memory:]
            except Exception as e:
                logger.debug(f"Could not load forensic IDS ledger: {e}")

    def record_event(self, event: IdsForensicEvent, deduplicate_raw: bool = False) -> bool:
        """Persist and index a forensic IDS event."""
        with self._lock:
            if deduplicate_raw and event.raw_log:
                h = hashlib.sha1(event.raw_log.encode('utf-8')).hexdigest()
                if h in self._seen_raw_hashes:
                    return False
                if len(self._seen_raw_hashes) > 8192:
                    self._seen_raw_hashes.clear()
                self._seen_raw_hashes.add(h)

            self._events.append(event)
            if len(self._events) > self.max_memory:
                self._events = self._events[-self.max_memory:]
            try:
                with open(self.log_path, 'a', encoding='utf-8') as f:
                    f.write(json.dumps(event.to_dict()) + '\n')
            except Exception as e:
                logger.debug(f"Error writing forensic IDS event: {e}")
        return True

    def ingest_external(
        self,
        layer: str,
        classification: str,
        severity: str,
        src_ip: str,
        dst_port: int = 0,
        protocol: str = 'TCP',
        details: str = '',
        src_port: int = 0,
        dst_ip: str = 'host',
        in_iface: str = '',
        threat_score: int = 25,
        rule_marker: str = '',
        raw_log: str = '',
        simulated: bool = False,
        timestamp: Optional[float] = None,
    ) -> IdsForensicEvent:
        """Ingest an event from Honeypot, Photonic MTP, LineageGuard, or Simulation."""
        norm_src = _normalize_ip(src_ip) or '0.0.0.0'
        ts = timestamp if timestamp is not None else time.time()
        sx, sz, angle = _compute_ip_sector(norm_src)
        port_int = int(dst_port or 0)
        color_map = {
            'KERNEL': 'crimson',
            'HONEYPOT': 'amber',
            'PHOTONIC': 'violet',
            'LINEAGE': 'lime',
            'SOCKET': 'cyan',
        }
        ev = IdsForensicEvent(
            event_id=uuid.uuid4().hex[:10],
            timestamp=ts,
            iso_time=datetime.fromtimestamp(ts).isoformat(timespec='milliseconds'),
            layer=layer.upper(),
            classification=classification,
            severity=severity,
            src_ip=norm_src,
            src_port=int(src_port or 0),
            dst_ip=dst_ip,
            dst_port=port_int,
            protocol=protocol.upper(),
            service=PORT_SERVICE_MAP.get(port_int, ''),
            in_iface=in_iface,
            threat_score=int(threat_score),
            rule_marker=rule_marker or layer.upper(),
            details=details,
            raw_log=raw_log or details,
            is_multicast=_is_multicast_or_broadcast(dst_ip, port_int),
            simulated=simulated,
            dimensions={
                'sector_x': sx,
                'sector_z': sz,
                'elevation_y': round(min(10.0, threat_score / 10.0), 2),
                'spectral_color': color_map.get(layer.upper(), 'crimson'),
                'vector_angle': round(angle, 3),
                'epoch_ts': int(ts),
            },
        )
        self.record_event(ev)
        return ev

    def get_events(
        self,
        limit: int = 400,
        layer: Optional[str] = None,
        search: Optional[str] = None,
        src_ip: Optional[str] = None,
        dst_port: Optional[int] = None,
        include_multicast: bool = True,
        min_ts: Optional[float] = None,
        max_ts: Optional[float] = None,
    ) -> list[IdsForensicEvent]:
        """Query forensic events across layer, spatial IP/port, multicast, and time dimensions."""
        with self._lock:
            items = list(self._events)

        layer_up = layer.upper() if layer and layer.upper() != 'ALL' else None
        q = search.strip().lower() if search else ''
        ip_filter = src_ip.strip() if src_ip else ''

        filtered: list[IdsForensicEvent] = []
        for ev in items:
            if not include_multicast and ev.is_multicast:
                continue
            if layer_up and ev.layer != layer_up:
                continue
            if ip_filter and ev.src_ip != ip_filter:
                continue
            if dst_port is not None and ev.dst_port != int(dst_port):
                continue
            if min_ts is not None and ev.timestamp < min_ts:
                continue
            if max_ts is not None and ev.timestamp > max_ts:
                continue
            if q:
                hay = f"{ev.src_ip} {ev.dst_port} {ev.service} {ev.protocol} {ev.classification} {ev.layer} {ev.details} {' '.join(ev.tcp_flags)}".lower()
                if q not in hay:
                    continue
            filtered.append(ev)

        return list(reversed(filtered[-max(1, limit):]))

    def clear(self):
        with self._lock:
            self._events.clear()
            self._seen_raw_hashes.clear()
            try:
                self.log_path.write_text('', encoding='utf-8')
            except OSError:
                pass

    def export_events(self, filepath: str, fmt: str = 'jsonl') -> bool:
        """Export complete forensic IDS ledger in JSONL, JSON, or CSV format."""
        with self._lock:
            snapshot = [e.to_dict() for e in self._events]
        try:
            parent = os.path.dirname(os.path.abspath(filepath))
            if parent:
                os.makedirs(parent, exist_ok=True)
            fmt_l = fmt.lower().strip()
            if fmt_l == 'jsonl':
                with open(filepath, 'w', encoding='utf-8') as f:
                    for item in snapshot:
                        f.write(json.dumps(item) + '\n')
            elif fmt_l == 'json':
                with open(filepath, 'w', encoding='utf-8') as f:
                    json.dump(snapshot, f, indent=2)
            elif fmt_l == 'csv':
                with open(filepath, 'w', newline='', encoding='utf-8') as f:
                    writer = csv.writer(f)
                    writer.writerow([
                        'Timestamp', 'Layer', 'Classification', 'Severity', 'Source IP', 'Src Port',
                        'Dest IP', 'Dest Port', 'Service', 'Protocol', 'TCP Flags', 'Interface',
                        'Threat Score', 'Rule Marker', 'Details', 'Raw Log',
                    ])
                    for e in snapshot:
                        writer.writerow([
                            e['iso_time'], e['layer'], e['classification'], e['severity'],
                            e['src_ip'], e['src_port'], e['dst_ip'], e['dst_port'], e['service'],
                            e['protocol'], ' '.join(e.get('tcp_flags', [])),
                            e['in_iface'] or e['out_iface'], e['threat_score'],
                            e['rule_marker'], e['details'], e['raw_log'],
                        ])
            else:
                return False
            return True
        except Exception as e:
            logger.error(f"Error exporting forensic IDS log: {e}")
            return False

    def simulate_probe_wave(self) -> int:
        """Emit a multi-vector RFC-5737 test probe wave into the 5D ledger for interactive testing."""
        now = time.time()
        samples = [
            ('KERNEL', 'SYN_PROBE', 'warning', '198.51.100.14', 22, 'TCP', 'Simulated SYN probe to SSH :22', 51422, 'enp10s0', 20),
            ('KERNEL', 'STEALTH_XMAS_NULL', 'alert', '198.51.100.14', 445, 'TCP', 'Simulated TCP Xmas probe [FIN PSH URG] to SMB :445', 51423, 'enp10s0', 45),
            ('KERNEL', 'PORT_SCAN', 'alert', '198.51.100.14', 3389, 'TCP', 'Simulated rapid sweep across RDP :3389', 51424, 'enp10s0', 60),
            ('HONEYPOT', 'CREDENTIAL_ATTEMPT', 'warning', '203.0.113.42', 22, 'TCP', 'Simulated decoy SSH brute-force attempt (user: admin)', 44810, 'enp10s0', 40),
            ('HONEYPOT', 'EXPLOIT_URL_PROBE', 'alert', '203.0.113.42', 80, 'TCP', 'Simulated scanner deflator trigger GET /.env', 44812, 'enp10s0', 65),
            ('HONEYPOT', 'CANARY_EXFIL', 'critical', '203.0.113.42', 80, 'TCP', 'Simulated canary download /backups/passwords_corporate.kdbx', 44815, 'enp10s0', 90),
            ('PHOTONIC', 'PHOTONIC_PHASE_PROBE', 'alert', '192.0.2.88', 48391, 'UDP', 'Simulated invalid HMAC Phase-Lock datagram', 39011, 'wlp9s0', 55),
            ('PHOTONIC', 'OPTICAL_TAP', 'critical', '192.0.2.88', 443, 'TCP', 'Simulated substrate dispersion & alien-wavelength alert', 39012, 'enp10s0', 80),
            ('LINEAGE', 'LINEAGE_ANOMALY', 'critical', '203.0.113.199', 443, 'TCP', 'Simulated dev supply-chain anomaly (npm -> curl)', 55102, 'utun420', 75),
        ]
        for idx, (layer, cls_name, sev, sip, dpt, proto, desc, spt, iface, score) in enumerate(samples):
            self.ingest_external(
                layer=layer,
                classification=cls_name,
                severity=sev,
                src_ip=sip,
                dst_port=dpt,
                protocol=proto,
                details=desc,
                src_port=spt,
                in_iface=iface,
                threat_score=score,
                rule_marker='SIMULATION_TEST',
                simulated=True,
                timestamp=now - (len(samples) - idx) * 0.4,
            )
        return len(samples)

    def build_city_snapshot(
        self,
        window_sec: Optional[float] = None,
        as_of_ts: Optional[float] = None,
        include_multicast: bool = False,
        layer_filter: Optional[str] = None,
        blocked_ips: Optional[set[str]] = None,
        live_connections: Optional[list] = None,
        photonic_status: Optional[dict] = None,
    ) -> dict:
        """
        Compile a multidimensional 3D cyber-city snapshot from forensic IDS events,
        live NetworkMonitor sockets, and Photonic MTP status.
        """
        cur_ts = as_of_ts if as_of_ts is not None else time.time()
        min_ts = (cur_ts - window_sec) if window_sec is not None else None
        blocked_set = set(blocked_ips or set())

        with self._lock:
            all_events = list(self._events)

        layer_up = layer_filter.upper() if layer_filter and layer_filter.upper() != 'ALL' else None
        filtered: list[IdsForensicEvent] = []
        for ev in all_events:
            if not include_multicast and ev.is_multicast:
                continue
            if layer_up and ev.layer != layer_up:
                continue
            if ev.timestamp > cur_ts:
                continue
            if min_ts is not None and ev.timestamp < min_ts:
                continue
            filtered.append(ev)

        coherence = float((photonic_status or {}).get('coherence_score', 100.0))
        # Central Core Citadel
        nodes: list[dict] = [{
            'id': 'core:host',
            'label': 'GIBSON HOST CORE',
            'sublabel': f'Coherence {coherence:.1f}%',
            'node_type': 'host_core',
            'x': 0.0,
            'z': 0.0,
            'height': 5.8,
            'width': 1.5,
            'color_rgb': LAYER_COLORS['CORE'],
            'layer': 'CORE',
            'hit_count': len(filtered),
            'ports': [],
            'threat_score': 0,
            'blocked': False,
            'classifications': [],
            'last_seen': cur_ts,
            'ip': '',
            'port': 0,
            'coherence_score': coherence,
        }]

        # Aggregate target ports from forensic events + active listening sockets
        port_hits: dict[int, int] = defaultdict(int)
        port_layers: dict[int, str] = {}
        for ev in filtered:
            if ev.dst_port > 0:
                port_hits[ev.dst_port] += 1
                port_layers.setdefault(ev.dst_port, ev.layer)

        if live_connections:
            for c in live_connections:
                if getattr(c, 'state', '') == 'LISTEN':
                    lp = int(getattr(c, 'local_port', 0) or 0)
                    if lp > 0:
                        port_hits.setdefault(lp, 0)

        # Ensure baseline key ports/services show as core district towers when quiet or active
        for base_p in (22, 80, 443):
            port_hits.setdefault(base_p, 0)

        top_ports = sorted(port_hits.items(), key=lambda kv: (-kv[1], kv[0]))[:12]
        service_node_ids: dict[int, str] = {}
        inner_r = 3.8
        for idx, (port_num, hits) in enumerate(top_ports):
            ang = (2.0 * math.pi * idx) / max(1, len(top_ports))
            svc_name = PORT_SERVICE_MAP.get(port_num, f'PORT-{port_num}')
            nid = f'svc:{port_num}'
            service_node_ids[port_num] = nid
            nodes.append({
                'id': nid,
                'label': f'{svc_name} :{port_num}',
                'sublabel': f'{hits} probes' if hits else 'Listening / Guarded',
                'node_type': 'service_tower',
                'x': round(math.cos(ang) * inner_r, 3),
                'z': round(math.sin(ang) * inner_r, 3),
                'height': round(2.2 + min(4.2, math.log1p(hits) * 1.15), 2),
                'width': 0.9,
                'color_rgb': LAYER_COLORS['SERVICE'] if hits == 0 else (0.18, 0.98, 0.82),
                'layer': 'SERVICE',
                'hit_count': hits,
                'ports': [port_num],
                'threat_score': min(100, hits * 5),
                'blocked': False,
                'classifications': [],
                'last_seen': cur_ts,
                'ip': '',
                'port': port_num,
            })

        # Aggregate external attacker / probe skyscrapers
        ip_agg: dict[str, dict] = {}
        for ev in filtered:
            sip = ev.src_ip
            if not sip:
                continue
            rec = ip_agg.get(sip)
            if rec is None:
                sx, sz, _ = _compute_ip_sector(sip)
                rec = {
                    'ip': sip,
                    'x': sx,
                    'z': sz,
                    'hits': 0,
                    'max_score': 0,
                    'ports': set(),
                    'layers': defaultdict(int),
                    'classifications': set(),
                    'last_seen': 0.0,
                    'simulated': False,
                }
                ip_agg[sip] = rec
            rec['hits'] += 1
            rec['max_score'] = max(rec['max_score'], ev.threat_score)
            if ev.dst_port > 0:
                rec['ports'].add(ev.dst_port)
            rec['layers'][ev.layer] += 1
            rec['classifications'].add(ev.classification)
            rec['last_seen'] = max(rec['last_seen'], ev.timestamp)
            if ev.simulated:
                rec['simulated'] = True

        # Cap rendered attacker skyscrapers to top 40 highest threat/activity
        sorted_ips = sorted(
            ip_agg.values(),
            key=lambda r: (r['max_score'], r['hits'], r['last_seen']),
            reverse=True,
        )[:40]

        attacker_ids: dict[str, str] = {}
        for rec in sorted_ips:
            sip = rec['ip']
            dominant_layer = max(rec['layers'].items(), key=lambda kv: kv[1])[0]
            aid = f'ip:{sip}'
            attacker_ids[sip] = aid
            height = 1.6 + min(7.8, math.log1p(rec['hits']) * 1.45 + (rec['max_score'] / 35.0))
            is_blk = sip in blocked_set
            nodes.append({
                'id': aid,
                'label': sip,
                'sublabel': f"{rec['hits']} hits • {len(rec['ports'])}p" + (' [BLOCKED]' if is_blk else ''),
                'node_type': 'attacker_tower',
                'x': rec['x'],
                'z': rec['z'],
                'height': round(height, 2),
                'width': 1.05,
                'color_rgb': LAYER_COLORS.get(dominant_layer, LAYER_COLORS['KERNEL']),
                'layer': dominant_layer,
                'hit_count': rec['hits'],
                'ports': sorted(rec['ports']),
                'threat_score': rec['max_score'],
                'blocked': is_blk,
                'classifications': sorted(rec['classifications']),
                'last_seen': rec['last_seen'],
                'ip': sip,
                'port': 0,
                'simulated': rec['simulated'],
            })

        # Build active 3D beams from recent events (newest 60)
        beams: list[dict] = []
        seen_beam_pairs: set[tuple[str, str]] = set()
        for ev in reversed(filtered):
            src_id = attacker_ids.get(ev.src_ip)
            if not src_id:
                continue
            dst_id = service_node_ids.get(ev.dst_port, 'core:host')
            pair = (src_id, dst_id)
            if pair in seen_beam_pairs:
                continue
            seen_beam_pairs.add(pair)
            age = max(0.0, cur_ts - ev.timestamp)
            beams.append({
                'src_id': src_id,
                'dst_id': dst_id,
                'color_rgb': LAYER_COLORS.get(ev.layer, LAYER_COLORS['KERNEL']),
                'layer': ev.layer,
                'protocol': ev.protocol,
                'port': ev.dst_port,
                'classification': ev.classification,
                'timestamp': ev.timestamp,
                'age_sec': age,
                'intensity': max(0.25, 1.0 - min(1.0, age / 120.0)),
            })
            if len(beams) >= 60:
                break

        ts_vals = [e.timestamp for e in all_events] if all_events else [cur_ts]
        return {
            'nodes': nodes,
            'beams': beams,
            'summary': {
                'total_events': len(all_events),
                'window_events': len(filtered),
                'unicast_probes': sum(1 for e in filtered if not e.is_multicast),
                'attackers_count': len(ip_agg),
                'targeted_ports': len(port_hits),
                'window_min_ts': min(ts_vals),
                'window_max_ts': max(ts_vals),
                'as_of_ts': cur_ts,
            },
        }


class IdsLogMonitor:
    """Streams kernel denied-packet events into IdsForensicLedger and raises alerts on bursts."""

    def __init__(
        self,
        fw_logger=None,
        notify_callback: Optional[Callable[[str], None]] = None,
        burst_threshold: int = 5,
        window_sec: float = 10.0,
        alert_cooldown_sec: float = 60.0,
        ledger: Optional[IdsForensicLedger] = None,
    ):
        self.fw_logger = fw_logger
        self.notify = notify_callback
        self.burst_threshold = burst_threshold
        self.window_sec = window_sec
        self.alert_cooldown_sec = alert_cooldown_sec
        self.ledger = ledger or IdsForensicLedger()

        self._lock = threading.RLock()
        self._hits_by_ip: dict[str, list[tuple[float, str]]] = defaultdict(list)
        self._last_alert_by_ip: dict[str, float] = {}
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._proc: Optional[subprocess.Popen] = None
        self.journal_accessible: Optional[bool] = None

    def analyze_log_line(
        self,
        line: str,
        now: Optional[float] = None,
        deduplicate_raw: bool = False,
    ) -> Optional[dict]:
        """Inspect a single kernel log line; record full forensics and return burst alert if triggered."""
        parsed = parse_kernel_packet_line(line, now=now)
        if not parsed:
            return None

        self.ledger.record_event(parsed, deduplicate_raw=deduplicate_raw)

        # Do not escalate normal LAN mDNS/SSDP discovery multicast into port-scan burst alerts
        if parsed.is_multicast:
            return None

        src_ip = parsed.src_ip
        dpt = str(parsed.dst_port) if parsed.dst_port else '?'
        proto = parsed.protocol
        ts = parsed.timestamp

        with self._lock:
            cutoff = ts - self.window_sec
            if len(self._hits_by_ip) > 2048:
                for k in list(self._hits_by_ip.keys()):
                    kept = [(t, p) for (t, p) in self._hits_by_ip[k] if t >= cutoff]
                    if kept:
                        self._hits_by_ip[k] = kept
                    else:
                        del self._hits_by_ip[k]
                self._last_alert_by_ip = {
                    k: v for k, v in self._last_alert_by_ip.items()
                    if (ts - v) < self.alert_cooldown_sec
                }
            recent = [(t, p) for (t, p) in self._hits_by_ip[src_ip] if t >= cutoff]
            recent.append((ts, dpt))
            self._hits_by_ip[src_ip] = recent

            unique_ports = {p for _, p in recent if p != '?'}
            is_scan = len(unique_ports) >= self.burst_threshold or len(recent) >= (self.burst_threshold * 2)
            if not is_scan:
                return None

            last_alert = self._last_alert_by_ip.get(src_ip)
            if last_alert is not None and (ts - last_alert) < self.alert_cooldown_sec:
                return None
            self._last_alert_by_ip[src_ip] = ts

        event_type = 'port_scan_detected' if len(unique_ports) >= self.burst_threshold else 'ids_alert'
        details = (
            f"IDS detected {proto} probe burst from {src_ip} "
            f"({len(recent)} drops across {len(unique_ports) or 1} port(s) in {int(self.window_sec)}s)"
        )
        alert = {
            'source_ip': src_ip,
            'event_type': event_type,
            'ports': sorted(unique_ports),
            'hit_count': len(recent),
            'details': details,
        }

        self.ledger.ingest_external(
            layer='KERNEL',
            classification='PORT_SCAN' if event_type == 'port_scan_detected' else 'PROBE_BURST',
            severity='alert',
            src_ip=src_ip,
            dst_port=parsed.dst_port,
            protocol=proto,
            details=details,
            in_iface=parsed.in_iface,
            threat_score=min(95, 50 + len(unique_ports) * 8),
            rule_marker=parsed.rule_marker,
            timestamp=ts,
        )

        if self.fw_logger:
            self.fw_logger.log_event(event_type, 'alert', details, extra={'ports': alert['ports']})
        if self.notify:
            try:
                self.notify(f"🛡️ IDS Alert: {details}")
            except Exception:
                pass
        return alert

    def hydrate_recent_kernel_logs(self, count: int = 150) -> int:
        """Read recent kernel netfilter history so probes prior to UI launch appear immediately."""
        added = 0
        try:
            res = subprocess.run(
                ['journalctl', '-k', '-n', str(int(count)), '-o', 'cat'],
                capture_output=True, text=True, timeout=3.0,
            )
            if res.returncode == 0:
                self.journal_accessible = True
                for line in res.stdout.splitlines():
                    parsed = parse_kernel_packet_line(line)
                    if parsed and self.ledger.record_event(parsed, deduplicate_raw=True):
                        added += 1
            else:
                self.journal_accessible = False
        except Exception as e:
            self.journal_accessible = False
            logger.debug(f"Could not hydrate recent kernel logs: {e}")
        return added

    def start(self):
        """Start background journalctl -k listener if available."""
        with self._lock:
            if self._running:
                return
            self._running = True
            self._thread = threading.Thread(target=self._stream_loop, daemon=True, name="ids-log-monitor")
            self._thread.start()
            logger.info("IDS kernel log monitor started")

    def stop(self):
        """Stop background log listener cleanly."""
        with self._lock:
            self._running = False
            proc = self._proc
            self._proc = None
        if proc:
            try:
                proc.terminate()
                proc.wait(timeout=1.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None

    def is_running(self) -> bool:
        return self._running

    def _stream_loop(self):
        self.hydrate_recent_kernel_logs(count=150)
        proc = None
        try:
            proc = subprocess.Popen(
                ['journalctl', '-k', '-f', '-n', '0', '-o', 'cat'],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                bufsize=1,
            )
            with self._lock:
                self._proc = proc
            self.journal_accessible = True
            if proc.stdout:
                for line in proc.stdout:
                    if not self._running:
                        break
                    self.analyze_log_line(line, deduplicate_raw=True)
        except Exception as e:
            self.journal_accessible = False
            logger.debug(f"IDS journalctl stream unavailable: {e}")
        finally:
            with self._lock:
                if proc is None or self._proc is proc:
                    self._proc = None
                if self._thread is threading.current_thread():
                    self._running = False
