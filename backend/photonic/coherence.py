"""
Vitorius Firewall - Photonic Coherence & Physical/Link Tap Sensor
Inspects Linux kernel interface substrates (/sys/class/net, ARP/neighbor tables,
default routes, and optical SFP/QSFP DOM diagnostics via ethtool when present)
to detect promiscuous taps, gateway MAC shifts, speed-downgrade taps, noise bursts,
and VPN optical-path eclipses.
"""

import logging
import os
import re
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

logger = logging.getLogger('vitorius.photonic.coherence')

IFF_UP = 0x1
IFF_RUNNING = 0x40
IFF_PROMISC = 0x100
TUNNEL_PREFIXES = (
    'utun', 'tun', 'tap', 'wg', 'proton', 'mullvad', 'tailscale', 'nordlynx', 'ppp'
)

_SFP_POWER_RE = re.compile(
    r'(?:Laser output power|Receiver signal average optical power|Module temperature)\s*:\s*([^\n]+)',
    re.IGNORECASE,
)


@dataclass
class InterfaceCoherence:
    """Photonic/link-layer coherence snapshot for a single Linux network interface."""

    iface: str
    kind: str
    operstate: str
    is_up: bool
    carrier: bool
    speed_mbps: int
    duplex: str
    promiscuous: bool
    carrier_changes: int
    rx_errors: int
    tx_errors: int
    rx_dropped: int
    tx_dropped: int
    rx_crc_errors: int
    tx_carrier_errors: int
    coherence_score: float
    gateway_ip: str = ""
    gateway_mac: str = ""
    optical_dom: Optional[dict] = None
    anomalies: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            'iface': self.iface,
            'kind': self.kind,
            'operstate': self.operstate,
            'is_up': self.is_up,
            'carrier': self.carrier,
            'speed_mbps': self.speed_mbps,
            'duplex': self.duplex,
            'promiscuous': self.promiscuous,
            'carrier_changes': self.carrier_changes,
            'rx_errors': self.rx_errors,
            'tx_errors': self.tx_errors,
            'rx_dropped': self.rx_dropped,
            'tx_dropped': self.tx_dropped,
            'rx_crc_errors': self.rx_crc_errors,
            'tx_carrier_errors': self.tx_carrier_errors,
            'coherence_score': round(self.coherence_score, 1),
            'gateway_ip': self.gateway_ip,
            'gateway_mac': self.gateway_mac,
            'optical_dom': self.optical_dom,
            'anomalies': list(self.anomalies),
        }


@dataclass
class CoherenceAlert:
    """Anomaly alert emitted by CoherenceGuard."""

    alert_type: str
    severity: str
    iface: str
    description: str
    details: dict = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


class CoherenceGuard:
    """Monitors Linux network substrates for taps, alien-wavelength MITM, and tunnel eclipses."""

    def __init__(
        self,
        sys_net_root: Optional[Path] = None,
        proc_arp_path: Optional[Path] = None,
        cmd_runner: Optional[Callable[[list[str], float], str]] = None,
    ):
        self.sys_net_root = Path(sys_net_root) if sys_net_root else Path('/sys/class/net')
        self.proc_arp_path = Path(proc_arp_path) if proc_arp_path else Path('/proc/net/arp')
        self._cmd_runner = cmd_runner or self._default_cmd_runner
        self._lock = threading.RLock()

        self._baseline_speed: dict[str, int] = {}
        self._baseline_gw_mac: dict[str, tuple[str, str]] = {}
        self._prev_promisc: dict[str, bool] = {}
        self._prev_counters: dict[str, dict[str, int]] = {}
        self._active_tunnels: set[str] = set()
        self._dom_cache: dict[str, tuple[float, Optional[dict]]] = {}
        self._last_snapshots: list[InterfaceCoherence] = []
        self._last_score: float = 100.0
        self._recent_alerts: list[CoherenceAlert] = []

    @staticmethod
    def _default_cmd_runner(argv: list[str], timeout: float = 1.5) -> str:
        try:
            res = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return res.stdout if res.returncode == 0 else ''
        except Exception:
            return ''

    @staticmethod
    def _read_text(path: Path, default: str = '') -> str:
        try:
            return path.read_text(encoding='utf-8', errors='ignore').strip()
        except OSError:
            return default

    @staticmethod
    def _read_int(path: Path, default: int = 0, base: int = 10) -> int:
        try:
            raw = path.read_text(encoding='utf-8', errors='ignore').strip()
            if not raw:
                return default
            val = int(raw, base)
            return max(0, val)
        except (OSError, ValueError):
            return default

    def _classify_interface(self, iface_dir: Path, iface: str) -> str:
        low = iface.lower()
        if low.startswith(TUNNEL_PREFIXES):
            return 'tunnel'
        if (iface_dir / 'wireless').is_dir() or low.startswith('wl'):
            return 'wireless'
        if low.startswith(('veth', 'docker', 'br-', 'virbr', 'podman')):
            return 'virtual'
        return 'ethernet'

    def _query_default_gateways(self) -> dict[str, str]:
        """Return {iface: gateway_ip} from `ip route show default`."""
        gateways: dict[str, str] = {}
        out = self._cmd_runner(['ip', 'route', 'show', 'default'], 1.5)
        for line in out.splitlines():
            tokens = line.split()
            gw = ''
            dev = ''
            for i, tok in enumerate(tokens):
                if tok == 'via' and i + 1 < len(tokens):
                    gw = tokens[i + 1]
                elif tok == 'dev' and i + 1 < len(tokens):
                    dev = tokens[i + 1]
            if dev and gw and dev not in gateways:
                gateways[dev] = gw
        return gateways

    def _query_neighbor_macs(self) -> dict[tuple[str, str], str]:
        """Return {(iface, ip): mac} from `ip neigh show` and /proc/net/arp fallback."""
        macs: dict[tuple[str, str], str] = {}
        out = self._cmd_runner(['ip', 'neigh', 'show'], 1.5)
        for line in out.splitlines():
            tokens = line.split()
            if len(tokens) < 4:
                continue
            ip_addr = tokens[0]
            dev = ''
            lladdr = ''
            for i, tok in enumerate(tokens):
                if tok == 'dev' and i + 1 < len(tokens):
                    dev = tokens[i + 1]
                elif tok == 'lladdr' and i + 1 < len(tokens):
                    lladdr = tokens[i + 1].lower()
            if dev and ip_addr and lladdr and lladdr != '00:00:00:00:00:00':
                macs[(dev, ip_addr)] = lladdr

        if self.proc_arp_path.is_file():
            try:
                lines = self.proc_arp_path.read_text(encoding='utf-8', errors='ignore').splitlines()[1:]
                for line in lines:
                    parts = line.split()
                    if len(parts) >= 6:
                        ip_addr, hw_addr, dev = parts[0], parts[3].lower(), parts[5]
                        if hw_addr not in ('00:00:00:00:00:00', '<incomplete>', '*'):
                            macs.setdefault((dev, ip_addr), hw_addr)
            except OSError:
                pass
        return macs

    def _query_optical_dom(self, iface: str, kind: str, speed_mbps: int) -> Optional[dict]:
        """Query SFP/QSFP optical DOM via `ethtool -m` when applicable (cached 30s)."""
        if kind != 'ethernet' or speed_mbps < 1000:
            return None
        now = time.time()
        with self._lock:
            cached = self._dom_cache.get(iface)
            if cached and (now - cached[0]) < 30.0:
                return cached[1]
        out = self._cmd_runner(['ethtool', '-m', iface], 1.5)
        dom = None
        if out:
            parsed = {}
            for line in out.splitlines():
                m = _SFP_POWER_RE.search(line)
                if m:
                    key = line.split(':', 1)[0].strip().lower().replace(' ', '_')
                    parsed[key] = m.group(1).strip()
            if parsed:
                dom = parsed
        with self._lock:
            self._dom_cache[iface] = (now, dom)
        return dom

    def sample(self) -> tuple[list[InterfaceCoherence], list[CoherenceAlert], float]:
        """Sample all active network interfaces and compute coherence scores and alerts."""
        if not self.sys_net_root.is_dir():
            return [], [], 100.0

        gateways = self._query_default_gateways()
        neighbors = self._query_neighbor_macs()
        snapshots: list[InterfaceCoherence] = []
        alerts: list[CoherenceAlert] = []
        seen_tunnels_up: set[str] = set()
        physical_uplink_up = False

        try:
            iface_names = sorted(os.listdir(self.sys_net_root))
        except OSError:
            return [], [], 100.0

        for iface in iface_names:
            if iface == 'lo':
                continue
            iface_dir = self.sys_net_root / iface
            if not iface_dir.is_dir():
                continue

            kind = self._classify_interface(iface_dir, iface)
            operstate = self._read_text(iface_dir / 'operstate', 'unknown').lower()
            flags = self._read_int(iface_dir / 'flags', 0, base=16)
            carrier = self._read_int(iface_dir / 'carrier', 0) == 1
            # TUN/VPN devices commonly report operstate='unknown' with IFF_UP (0x1) and carrier=1 (flags e.g. 0x91)
            is_up = (operstate == 'up') or (carrier and bool(flags & IFF_UP))
            promisc = bool(flags & IFF_PROMISC)

            if kind == 'tunnel' and is_up:
                seen_tunnels_up.add(iface)
            if kind in ('ethernet', 'wireless') and is_up:
                physical_uplink_up = True

            speed_mbps = self._read_int(iface_dir / 'speed', 0)
            duplex = self._read_text(iface_dir / 'duplex', 'unknown') or 'unknown'
            carrier_changes = self._read_int(iface_dir / 'carrier_changes', 0)

            stats_dir = iface_dir / 'statistics'
            rx_errors = self._read_int(stats_dir / 'rx_errors', 0)
            tx_errors = self._read_int(stats_dir / 'tx_errors', 0)
            rx_dropped = self._read_int(stats_dir / 'rx_dropped', 0)
            tx_dropped = self._read_int(stats_dir / 'tx_dropped', 0)
            rx_crc = self._read_int(stats_dir / 'rx_crc_errors', 0)
            tx_carrier_err = self._read_int(stats_dir / 'tx_carrier_errors', 0)

            gw_ip = gateways.get(iface, '')
            gw_mac = neighbors.get((iface, gw_ip), '') if gw_ip else ''
            optical_dom = self._query_optical_dom(iface, kind, speed_mbps)

            score = 100.0
            anomalies: list[str] = []

            with self._lock:
                # 1. Promiscuous mode ("Optical Tap") detection
                was_promisc = self._prev_promisc.get(iface, False)
                if promisc:
                    score -= 35.0
                    anomalies.append('PROMISC_OPTICAL_TAP')
                    if not was_promisc:
                        alerts.append(CoherenceAlert(
                            alert_type='PROMISC_OPTICAL_TAP',
                            severity='critical',
                            iface=iface,
                            description=f"Interface '{iface}' entered promiscuous mode (IFF_PROMISC packet tap detected)",
                            details={'flags': hex(flags)},
                        ))
                self._prev_promisc[iface] = promisc

                # 2. Gateway MAC shift ("Alien-Wavelength ARP Spoofing") detection
                if gw_ip and gw_mac:
                    prev_entry = self._baseline_gw_mac.get(iface)
                    if prev_entry and prev_entry[0] == gw_ip and prev_entry[1] != gw_mac:
                        score -= 45.0
                        anomalies.append('ALIEN_WAVELENGTH_ARP_SHIFT')
                        alerts.append(CoherenceAlert(
                            alert_type='ALIEN_WAVELENGTH_ARP_SHIFT',
                            severity='critical',
                            iface=iface,
                            description=(
                                f"Gateway MAC shifted on '{iface}' ({gw_ip}): "
                                f"{prev_entry[1]} -> {gw_mac} (possible ARP MITM)"
                            ),
                            details={'gateway_ip': gw_ip, 'old_mac': prev_entry[1], 'new_mac': gw_mac},
                        ))
                    self._baseline_gw_mac[iface] = (gw_ip, gw_mac)

                # 3. Physical link speed downgrade ("Inline Hardware Tap") detection
                if kind == 'ethernet' and is_up and speed_mbps > 0:
                    base_spd = self._baseline_speed.get(iface, 0)
                    if base_spd >= 1000 and speed_mbps <= 100:
                        score -= 25.0
                        anomalies.append('SUBSTRATE_DOWNGRADE_TAP')
                        alerts.append(CoherenceAlert(
                            alert_type='SUBSTRATE_DOWNGRADE_TAP',
                            severity='alert',
                            iface=iface,
                            description=(
                                f"Link speed downgraded on '{iface}' from {base_spd} Mb/s to {speed_mbps} Mb/s "
                                f"(possible passive inline tap or degraded cable)"
                            ),
                            details={'baseline_mbps': base_spd, 'current_mbps': speed_mbps},
                        ))
                    elif speed_mbps > base_spd:
                        self._baseline_speed[iface] = speed_mbps

                # 4. Carrier flap & packet noise dispersion deltas
                prev_c = self._prev_counters.get(iface)
                if prev_c:
                    flap_delta = max(0, carrier_changes - prev_c['carrier_changes'])
                    err_delta = (
                        max(0, rx_errors - prev_c['rx_errors'])
                        + max(0, tx_errors - prev_c['tx_errors'])
                        + max(0, rx_dropped - prev_c['rx_dropped'])
                        + max(0, rx_crc - prev_c['rx_crc'])
                        + max(0, tx_carrier_err - prev_c['tx_carrier_err'])
                    )
                    if flap_delta >= 3:
                        score -= 15.0
                        anomalies.append('CARRIER_FLAP_STORM')
                        alerts.append(CoherenceAlert(
                            alert_type='CARRIER_FLAP_STORM',
                            severity='warning',
                            iface=iface,
                            description=f"Rapid carrier oscillation on '{iface}' (+{flap_delta} transitions)",
                            details={'carrier_changes_delta': flap_delta},
                        ))
                    if err_delta >= 50:
                        penalty = min(25.0, err_delta / 4.0)
                        score -= penalty
                        anomalies.append('OPTICAL_NOISE_DISPERSION')
                        alerts.append(CoherenceAlert(
                            alert_type='OPTICAL_NOISE_DISPERSION',
                            severity='warning',
                            iface=iface,
                            description=f"Packet error/drop burst on '{iface}' (+{err_delta} frame anomalies)",
                            details={'error_delta': err_delta},
                        ))

                self._prev_counters[iface] = {
                    'carrier_changes': carrier_changes,
                    'rx_errors': rx_errors,
                    'tx_errors': tx_errors,
                    'rx_dropped': rx_dropped,
                    'rx_crc': rx_crc,
                    'tx_carrier_err': tx_carrier_err,
                }

            score = max(0.0, min(100.0, score))
            snapshots.append(InterfaceCoherence(
                iface=iface,
                kind=kind,
                operstate=operstate,
                is_up=is_up,
                carrier=carrier,
                speed_mbps=speed_mbps,
                duplex=duplex,
                promiscuous=promisc,
                carrier_changes=carrier_changes,
                rx_errors=rx_errors,
                tx_errors=tx_errors,
                rx_dropped=rx_dropped,
                tx_dropped=tx_dropped,
                rx_crc_errors=rx_crc,
                tx_carrier_errors=tx_carrier_err,
                coherence_score=score,
                gateway_ip=gw_ip,
                gateway_mac=gw_mac,
                optical_dom=optical_dom,
                anomalies=anomalies,
            ))

        # 5. VPN Tunnel Eclipse detection
        with self._lock:
            eclipsed = self._active_tunnels - seen_tunnels_up
            if eclipsed and physical_uplink_up:
                for tun in sorted(eclipsed):
                    alerts.append(CoherenceAlert(
                        alert_type='PHOTON_TUNNEL_ECLIPSE',
                        severity='critical',
                        iface=tun,
                        description=f"Protected tunnel '{tun}' dropped while physical uplink remains active (leak risk)",
                        details={'tunnel_iface': tun},
                    ))
            self._active_tunnels = set(seen_tunnels_up)

            up_scores = [s.coherence_score for s in snapshots if s.is_up]
            global_score = (min(up_scores) * 0.6 + (sum(up_scores) / len(up_scores)) * 0.4) if up_scores else 100.0
            self._last_snapshots = snapshots
            self._last_score = round(global_score, 1)
            if alerts:
                self._recent_alerts = (alerts + self._recent_alerts)[:50]

        return snapshots, alerts, round(global_score, 1)

    def get_latest(self) -> tuple[list[InterfaceCoherence], float, list[CoherenceAlert]]:
        with self._lock:
            return list(self._last_snapshots), self._last_score, list(self._recent_alerts)
