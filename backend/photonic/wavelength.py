"""
Vitorius Firewall - WDM Spectral Lane Policer
Classifies Linux traffic into virtual optical wavelength lanes (1310nm-1610nm)
using an atomic `nftables` (`inet vfw_photon_mtp`) packet-marking & counter table,
and supports optical attenuation / dark-lane prism refraction via `tc` / `nftables`.
"""

import ipaddress
import logging
import threading
from typing import Optional

logger = logging.getLogger('vitorius.photonic.wavelength')

WDM_TABLE_NAME = 'vfw_photon_mtp'

WAVELENGTH_LANES = [
    {
        'id': 'lambda_0_core',
        'label': 'λ0 • 1310 nm Core Control',
        'mark': '0x1310',
        'description': 'Loopback, DNS (53), DHCP (67-68/546-547), NTP (123)',
    },
    {
        'id': 'lambda_1_sovereign',
        'label': 'λ1 • 1550 nm Sovereign Encrypted',
        'mark': '0x1550',
        'description': 'VPN tunnels, TLS/HTTPS (443, 8443), WireGuard (51820), SSH (22)',
    },
    {
        'id': 'lambda_2_sandbox',
        'label': 'λ2 • 1570 nm Ephemeral Sandbox',
        'mark': '0x1570',
        'description': 'General dynamic application and workstation traffic',
    },
    {
        'id': 'lambda_3_dark',
        'label': 'λ3 • 1610 nm Dark / Refracted Sinkhole',
        'mark': '0x1610',
        'description': 'Refracted hostile peers & attenuated flows',
    },
]


class WdmSpectralPolicer:
    """Manages WDM wavelength classification in nftables and dark-lane attenuation."""

    def __init__(self, firewall_core):
        self.core = firewall_core
        self._lock = threading.RLock()
        self.enabled = False
        self.dark_ips: set[str] = set()
        self.attenuated_iface: str = ''
        self.tunnel_ifaces: list[str] = []

    @staticmethod
    def _normalize_ip(ip_str: str) -> Optional[tuple[str, str]]:
        try:
            addr = ipaddress.ip_address(str(ip_str).strip())
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                addr = addr.ipv4_mapped
            if addr.is_loopback or addr.is_unspecified:
                return None
            return str(addr), ('ip6' if addr.version == 6 else 'ip')
        except ValueError:
            try:
                net = ipaddress.ip_network(str(ip_str).strip(), strict=False)
                if net.is_loopback or net.is_unspecified:
                    return None
                return str(net), ('ip6' if net.version == 6 else 'ip')
            except ValueError:
                return None

    def set_tunnel_interfaces(self, ifaces: list[str]):
        with self._lock:
            self.tunnel_ifaces = [
                i for i in ifaces
                if i and len(i) <= 15 and all(c.isalnum() or c in '_-.' for c in i)
            ]

    def build_nft_script(self) -> str:
        """Build atomic `inet vfw_photon_mtp` script implementing WDM spectral lanes."""
        with self._lock:
            dark_list = sorted(self.dark_ips)
            tuns = list(self.tunnel_ifaces)

        lines = [
            f"add table inet {WDM_TABLE_NAME}",
            f"flush table inet {WDM_TABLE_NAME}",
            f"table inet {WDM_TABLE_NAME} {{",
            "    chain spectral_input {",
            "        type filter hook input priority -5; policy accept;",
        ]

        # Dark-lane (lambda_3) ingress refraction/drop
        for raw_ip in dark_list:
            norm = self._normalize_ip(raw_ip)
            if not norm:
                continue
            canon, fam = norm
            lines.append(
                f'        {fam} saddr {canon} meta mark set 0x1610 counter drop comment "lambda_3_dark"'
            )

        lines.extend([
            '        iifname "lo" meta mark set 0x1310 counter accept comment "lambda_0_core"',
            '        udp sport { 53, 67, 68, 123, 546, 547 } meta mark set 0x1310 counter accept comment "lambda_0_core"',
        ])
        for tun in tuns:
            lines.append(
                f'        iifname "{tun}" meta mark set 0x1550 counter accept comment "lambda_1_sovereign"'
            )
        lines.extend([
            '        tcp sport { 22, 443, 8443 } meta mark set 0x1550 counter accept comment "lambda_1_sovereign"',
            '        udp sport { 443, 51820 } meta mark set 0x1550 counter accept comment "lambda_1_sovereign"',
            '        meta mark set 0x1570 counter accept comment "lambda_2_sandbox"',
            "    }",
            "    chain spectral_output {",
            "        type filter hook output priority -5; policy accept;",
        ])

        for raw_ip in dark_list:
            norm = self._normalize_ip(raw_ip)
            if not norm:
                continue
            canon, fam = norm
            lines.append(
                f'        {fam} daddr {canon} meta mark set 0x1610 counter drop comment "lambda_3_dark"'
            )

        lines.extend([
            '        oifname "lo" meta mark set 0x1310 counter accept comment "lambda_0_core"',
            '        udp dport { 53, 67, 68, 123, 546, 547 } meta mark set 0x1310 counter accept comment "lambda_0_core"',
        ])
        for tun in tuns:
            lines.append(
                f'        oifname "{tun}" meta mark set 0x1550 counter accept comment "lambda_1_sovereign"'
            )
        lines.extend([
            '        tcp dport { 22, 443, 8443 } meta mark set 0x1550 counter accept comment "lambda_1_sovereign"',
            '        udp dport { 443, 51820 } meta mark set 0x1550 counter accept comment "lambda_1_sovereign"',
            '        meta mark set 0x1570 counter accept comment "lambda_2_sandbox"',
            "    }",
            "}",
        ])
        return "\n".join(lines) + "\n"

    def activate(self, tunnel_ifaces: Optional[list[str]] = None) -> tuple[bool, str]:
        if tunnel_ifaces is not None:
            self.set_tunnel_interfaces(tunnel_ifaces)
        script = self.build_nft_script()
        ok, msg = self.core.apply_photon_nft(WDM_TABLE_NAME, script)
        if ok:
            with self._lock:
                self.enabled = True
        return ok, msg

    def deactivate(self) -> tuple[bool, str]:
        ok, msg = self.core.delete_photon_nft(WDM_TABLE_NAME)
        if ok:
            with self._lock:
                self.enabled = False
        return ok, msg

    def refract_ip(self, ip: str, apply_if_active: bool = True) -> tuple[bool, str]:
        """Enroll an IP into the λ3 Dark Sinkhole lane."""
        norm = self._normalize_ip(ip)
        if not norm:
            return False, f"Invalid or protected IP for dark lane: {ip}"
        canon, _ = norm
        with self._lock:
            self.dark_ips.add(canon)
            is_on = self.enabled
        if apply_if_active and is_on:
            return self.activate()
        return True, f"Enrolled {canon} in λ3 Dark lane"

    def release_dark_ip(self, ip: str, apply_if_active: bool = True) -> tuple[bool, str]:
        norm = self._normalize_ip(ip)
        canon = norm[0] if norm else str(ip).strip()
        with self._lock:
            self.dark_ips.discard(canon)
            is_on = self.enabled
        if apply_if_active and is_on:
            return self.activate()
        return True, f"Removed {canon} from λ3 Dark lane"

    def apply_attenuation(self, iface: str, delay_ms: int = 120, loss_pct: float = 0.0, rate_kbps: int = 0) -> tuple[bool, str]:
        ok, msg = self.core.apply_tc_attenuation(iface, delay_ms=delay_ms, loss_pct=loss_pct, rate_kbps=rate_kbps)
        if ok:
            with self._lock:
                self.attenuated_iface = iface
        return ok, msg

    def clear_attenuation(self, iface: Optional[str] = None) -> tuple[bool, str]:
        target = iface or self.attenuated_iface
        if not target:
            return True, "No attenuated interface configured"
        ok, msg = self.core.clear_tc_attenuation(target)
        if ok and target == self.attenuated_iface:
            with self._lock:
                self.attenuated_iface = ''
        return ok, msg

    def get_lane_telemetry(self, monitor=None) -> list[dict]:
        """
        Return per-wavelength lane telemetry. Uses kernel nftables JSON counters when
        readable, and enriches with live socket flow distribution from NetworkMonitor.
        """
        nft_counts: dict[str, dict[str, int]] = {
            lane['id']: {'packets': 0, 'bytes': 0} for lane in WAVELENGTH_LANES
        }
        kernel_source = False

        if self.enabled and hasattr(self.core, 'nft_list_table_json'):
            raw = self.core.nft_list_table_json(WDM_TABLE_NAME)
            for item in raw.get('nftables', []):
                rule = item.get('rule') if isinstance(item, dict) else None
                if not rule:
                    continue
                comment = rule.get('comment', '')
                if comment not in nft_counts:
                    continue
                for expr in rule.get('expr', []):
                    if isinstance(expr, dict) and 'counter' in expr:
                        c = expr['counter']
                        nft_counts[comment]['packets'] += int(c.get('packets', 0))
                        nft_counts[comment]['bytes'] += int(c.get('bytes', 0))
                        kernel_source = True

        # Live socket classification from NetworkMonitor
        flow_counts = {lane['id']: 0 for lane in WAVELENGTH_LANES}
        with self._lock:
            dark_set = set(self.dark_ips)
        if monitor and hasattr(monitor, 'get_cached_connections'):
            for conn in monitor.get_cached_connections():
                r_ip = getattr(conn, 'remote_ip', '')
                l_port = int(getattr(conn, 'local_port', 0) or 0)
                r_port = int(getattr(conn, 'remote_port', 0) or 0)
                if r_ip in dark_set:
                    flow_counts['lambda_3_dark'] += 1
                elif l_port in (53, 67, 68, 123, 546, 547) or r_port in (53, 67, 68, 123, 546, 547):
                    flow_counts['lambda_0_core'] += 1
                elif r_port in (22, 443, 8443, 51820) or l_port in (22, 443, 8443, 51820):
                    flow_counts['lambda_1_sovereign'] += 1
                else:
                    flow_counts['lambda_2_sandbox'] += 1

        results = []
        for lane in WAVELENGTH_LANES:
            lid = lane['id']
            results.append({
                **lane,
                'packets': nft_counts[lid]['packets'],
                'bytes': nft_counts[lid]['bytes'],
                'active_flows': flow_counts[lid],
                'kernel_telemetry': kernel_source,
            })
        return results
