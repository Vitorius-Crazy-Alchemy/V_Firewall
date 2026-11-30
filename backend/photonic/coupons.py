"""
Vitorius Firewall - Micro-Transfer Photonic (MTP) Coupon Engine
Models silicon-photonic Micro-Transfer Printing (MTP) as atomic, SHA-256 attested
security policy coupons that are alignment-checked and bonded onto specific Linux
network interface substrates (`nftables` `inet vfw_photon_*` tables).
"""

import hashlib
import json
import logging
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from backend.photonic.coherence import TUNNEL_PREFIXES

logger = logging.getLogger('vitorius.photonic.coupons')

_IFACE_NAME_RE = re.compile(r'^(?:all|[A-Za-z0-9_.-]{1,15})$')

COUPON_CATALOG: dict[str, dict] = {
    'photon_vpn_killswitch': {
        'name': 'Optical Path Lock (VPN Kill-Switch)',
        'wavelength_nm': 1550,
        'table_name': 'vfw_photon_vpn',
        'category': 'egress_isolation',
        'description': (
            'Pins outbound WAN traffic exclusively to the active VPN tunnel substrate '
            '(e.g. utun420/wg0), dropping cleartext physical-NIC leaks on tunnel eclipse.'
        ),
    },
    'photon_dark_stealth': {
        'name': 'Dark-Fiber Stealth Shield',
        'wavelength_nm': 1530,
        'table_name': 'vfw_photon_stealth',
        'category': 'recon_suppression',
        'description': (
            'Drops invalid conntrack states and malformed TCP reconnaissance probes '
            '(Xmas, Null, SYN+FIN, SYN+RST) at the nftables pre-filter boundary.'
        ),
    },
    'photon_anti_mitm': {
        'name': 'Alien-Wavelength Redirect Guard',
        'wavelength_nm': 1490,
        'table_name': 'vfw_photon_mitm',
        'category': 'link_integrity',
        'description': (
            'Blocks ICMPv4/ICMPv6 route redirects on the bonded interface substrate to '
            'prevent link-layer path hijacking.'
        ),
    },
    'photon_prism_egress': {
        'name': 'Prism Cleartext Egress Suppressor',
        'wavelength_nm': 1590,
        'table_name': 'vfw_photon_egress',
        'category': 'egress_hygiene',
        'description': (
            'Blocks unencrypted legacy outbound protocols (FTP/21, Telnet/23, SMB/445, IRC/6667) '
            'from leaving the selected interface substrate.'
        ),
    },
}


@dataclass
class StampedCoupon:
    """Represents a security coupon currently bonded onto a Linux interface substrate."""

    coupon_id: str
    name: str
    wavelength_nm: int
    table_name: str
    substrate_iface: str
    stamp_hash: str
    stamped_at: float

    def to_dict(self) -> dict:
        return {
            'coupon_id': self.coupon_id,
            'name': self.name,
            'wavelength_nm': self.wavelength_nm,
            'table_name': self.table_name,
            'substrate_iface': self.substrate_iface,
            'stamp_hash': self.stamp_hash,
            'stamped_at': self.stamped_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> 'StampedCoupon':
        return cls(
            coupon_id=str(data['coupon_id']),
            name=str(data.get('name', data['coupon_id'])),
            wavelength_nm=int(data.get('wavelength_nm', 1550)),
            table_name=str(data['table_name']),
            substrate_iface=str(data.get('substrate_iface', 'all')),
            stamp_hash=str(data.get('stamp_hash', '')),
            stamped_at=float(data.get('stamped_at', 0.0)),
        )


class MtpCouponEngine:
    """Manages alignment verification, cryptographic stamping, and transfer of MTP coupons."""

    def __init__(
        self,
        firewall_core,
        state_file: Optional[Path] = None,
        sys_net_root: Optional[Path] = None,
    ):
        self.core = firewall_core
        self.sys_net_root = Path(sys_net_root) if sys_net_root else Path('/sys/class/net')
        if state_file:
            self.state_file = Path(state_file)
        else:
            try:
                self.state_file = Path.home() / '.config' / 'v-firewall' / 'photonic_coupons.json'
            except OSError:
                self.state_file = Path(__file__).resolve().parent.parent.parent / '.storage' / 'photonic_coupons.json'

        self._lock = threading.RLock()
        self.stamped: dict[str, StampedCoupon] = {}
        self._load_state()

    def _load_state(self):
        with self._lock:
            if not self.state_file.is_file():
                return
            try:
                raw = json.loads(self.state_file.read_text(encoding='utf-8'))
                if isinstance(raw, dict):
                    for cid, entry in raw.items():
                        if cid in COUPON_CATALOG and isinstance(entry, dict):
                            self.stamped[cid] = StampedCoupon.from_dict(entry)
            except Exception as e:
                logger.debug(f"Could not load photonic coupon state: {e}")

    def _save_state(self):
        with self._lock:
            try:
                self.state_file.parent.mkdir(parents=True, exist_ok=True)
                data = {cid: c.to_dict() for cid, c in self.stamped.items()}
                fd, tmp_name = tempfile.mkstemp(prefix='.coupons_', suffix='.tmp', dir=str(self.state_file.parent))
                try:
                    with os.fdopen(fd, 'w', encoding='utf-8') as f:
                        json.dump(data, f, indent=2)
                    os.replace(tmp_name, self.state_file)
                except Exception:
                    try:
                        os.unlink(tmp_name)
                    except OSError:
                        pass
                    raise
            except Exception as e:
                logger.debug(f"Could not save photonic coupon state: {e}")

    def list_available_interfaces(self) -> list[str]:
        """Return available non-loopback Linux interfaces from /sys/class/net."""
        if not self.sys_net_root.is_dir():
            return []
        try:
            return sorted(
                i for i in os.listdir(self.sys_net_root)
                if i != 'lo' and (self.sys_net_root / i).is_dir()
            )
        except OSError:
            return []

    def discover_tunnel_interface(self) -> Optional[str]:
        """Return the first active VPN/tunnel interface if present."""
        for iface in self.list_available_interfaces():
            if iface.lower().startswith(TUNNEL_PREFIXES):
                return iface
        return None

    def verify_alignment(self, coupon_id: str, substrate_iface: str) -> tuple[bool, str, str]:
        """
        Perform MTP substrate alignment pre-flight check.
        Returns (ok, resolved_substrate, message).
        """
        if coupon_id not in COUPON_CATALOG:
            return False, '', f"Unknown MTP coupon: {coupon_id}"

        iface = str(substrate_iface or '').strip()
        if coupon_id == 'photon_vpn_killswitch':
            if not iface or iface == 'all':
                tun = self.discover_tunnel_interface()
                if not tun:
                    return False, '', "No active VPN tunnel interface (utun*/wg*/tun*) detected for Optical Path Lock"
                iface = tun
        elif not iface:
            iface = 'all'

        if not _IFACE_NAME_RE.fullmatch(iface):
            return False, '', f"Invalid interface substrate name: {iface}"

        if iface != 'all':
            available = self.list_available_interfaces()
            if iface not in available:
                return False, '', f"Substrate interface '{iface}' is not present in kernel sysfs"
            if coupon_id == 'photon_vpn_killswitch' and not iface.lower().startswith(TUNNEL_PREFIXES):
                return False, '', f"Optical Path Lock requires a VPN tunnel substrate (got '{iface}')"

        return True, iface, f"Aligned {coupon_id} to substrate '{iface}'"

    @staticmethod
    def compute_stamp_hash(coupon_id: str, substrate_iface: str, nft_script: str) -> str:
        """Compute deterministic SHA-256 stamp digest for a bonded MTP coupon."""
        h = hashlib.sha256()
        h.update(coupon_id.encode('utf-8'))
        h.update(b'|')
        h.update(substrate_iface.encode('utf-8'))
        h.update(b'|')
        h.update(nft_script.encode('utf-8'))
        return h.hexdigest()

    def build_coupon_nft_script(self, coupon_id: str, substrate_iface: str) -> str:
        """Generate the atomic `inet vfw_photon_*` nftables script for a coupon."""
        if coupon_id not in COUPON_CATALOG:
            raise ValueError(f"Unknown coupon: {coupon_id}")
        if not _IFACE_NAME_RE.fullmatch(substrate_iface):
            raise ValueError(f"Invalid substrate interface: {substrate_iface}")

        table = COUPON_CATALOG[coupon_id]['table_name']
        if coupon_id == 'photon_vpn_killswitch':
            if substrate_iface == 'all':
                raise ValueError("photon_vpn_killswitch requires a specific tunnel interface")
            return (
                f"add table inet {table}\n"
                f"flush table inet {table}\n"
                f"table inet {table} {{\n"
                f"    chain output {{\n"
                f"        type filter hook output priority -5; policy accept;\n"
                f"        oifname \"lo\" accept\n"
                f"        oifname \"{substrate_iface}\" counter accept comment \"photon_vpn_tunnel_pass\"\n"
                f"        ip daddr {{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 127.0.0.0/8 }} accept\n"
                f"        ip6 daddr {{ ::1, fe80::/10, fc00::/7 }} accept\n"
                f"        udp dport {{ 67, 68, 546, 547, 5353, 51820, 1194, 4500, 500 }} accept\n"
                f"        oifname != \"{substrate_iface}\" counter drop comment \"photon_vpn_leak_drop\"\n"
                f"    }}\n"
                f"}}\n"
            )

        in_prefix = f'iifname "{substrate_iface}" ' if substrate_iface != 'all' else ''
        out_prefix = f'oifname "{substrate_iface}" ' if substrate_iface != 'all' else ''

        if coupon_id == 'photon_dark_stealth':
            return (
                f"add table inet {table}\n"
                f"flush table inet {table}\n"
                f"table inet {table} {{\n"
                f"    chain input {{\n"
                f"        type filter hook input priority -5; policy accept;\n"
                f"        {in_prefix}ct state invalid counter drop comment \"photon_invalid_drop\"\n"
                f"        {in_prefix}tcp flags & (fin | syn | rst | psh | ack | urg) == 0 counter drop comment \"photon_null_drop\"\n"
                f"        {in_prefix}tcp flags & (fin | syn) == fin | syn counter drop comment \"photon_synfin_drop\"\n"
                f"        {in_prefix}tcp flags & (syn | rst) == syn | rst counter drop comment \"photon_synrst_drop\"\n"
                f"        {in_prefix}tcp flags & (fin | syn | rst | psh | ack | urg) == fin | psh | urg counter drop comment \"photon_xmas_drop\"\n"
                f"    }}\n"
                f"}}\n"
            )

        if coupon_id == 'photon_anti_mitm':
            return (
                f"add table inet {table}\n"
                f"flush table inet {table}\n"
                f"table inet {table} {{\n"
                f"    chain input {{\n"
                f"        type filter hook input priority -5; policy accept;\n"
                f"        {in_prefix}icmp type redirect counter drop comment \"photon_icmp_redirect_drop\"\n"
                f"        {in_prefix}icmpv6 type nd-redirect counter drop comment \"photon_icmpv6_redirect_drop\"\n"
                f"    }}\n"
                f"}}\n"
            )

        if coupon_id == 'photon_prism_egress':
            return (
                f"add table inet {table}\n"
                f"flush table inet {table}\n"
                f"table inet {table} {{\n"
                f"    chain output {{\n"
                f"        type filter hook output priority -5; policy accept;\n"
                f"        {out_prefix}tcp dport {{ 21, 23, 445, 6667 }} counter reject with icmpx type admin-prohibited comment \"photon_cleartext_reject\"\n"
                f"    }}\n"
                f"}}\n"
            )

        raise ValueError(f"Unsupported coupon id: {coupon_id}")

    def stamp_coupon(self, coupon_id: str, substrate_iface: str = '') -> tuple[bool, str, Optional[StampedCoupon]]:
        """Alignment-verify, sign, and micro-transfer a coupon onto a target substrate."""
        ok_align, resolved_iface, align_msg = self.verify_alignment(coupon_id, substrate_iface)
        if not ok_align:
            return False, align_msg, None

        meta = COUPON_CATALOG[coupon_id]
        script = self.build_coupon_nft_script(coupon_id, resolved_iface)
        stamp_hash = self.compute_stamp_hash(coupon_id, resolved_iface, script)

        ok, msg = self.core.apply_photon_nft(meta['table_name'], script)
        if not ok:
            return False, msg, None

        stamped = StampedCoupon(
            coupon_id=coupon_id,
            name=meta['name'],
            wavelength_nm=meta['wavelength_nm'],
            table_name=meta['table_name'],
            substrate_iface=resolved_iface,
            stamp_hash=stamp_hash,
            stamped_at=time.time(),
        )
        with self._lock:
            self.stamped[coupon_id] = stamped
            self._save_state()
        logger.info(f"MTP Coupon [{coupon_id}] stamped on '{resolved_iface}' (digest {stamp_hash[:12]}...)")
        return True, f"Coupon '{meta['name']}' bonded to '{resolved_iface}'", stamped

    def peel_coupon(self, coupon_id: str) -> tuple[bool, str]:
        """Cleanly detach an active MTP coupon from its kernel nftables substrate."""
        if coupon_id not in COUPON_CATALOG:
            return False, f"Unknown coupon: {coupon_id}"
        table_name = COUPON_CATALOG[coupon_id]['table_name']
        ok, msg = self.core.delete_photon_nft(table_name)
        if not ok:
            return False, msg
        with self._lock:
            self.stamped.pop(coupon_id, None)
            self._save_state()
        logger.info(f"MTP Coupon [{coupon_id}] peeled cleanly from kernel substrate")
        return True, f"Coupon '{COUPON_CATALOG[coupon_id]['name']}' peeled"

    def transfer_coupon(self, coupon_id: str, target_iface: str) -> tuple[bool, str, Optional[StampedCoupon]]:
        """Atomically re-align and re-bond an active coupon onto a new interface substrate."""
        return self.stamp_coupon(coupon_id, target_iface)

    def get_catalog_status(self) -> list[dict]:
        """Return all built-in coupons enriched with live bonded/stamp status."""
        with self._lock:
            active_map = dict(self.stamped)
        rows = []
        for cid, meta in COUPON_CATALOG.items():
            bonded = active_map.get(cid)
            rows.append({
                'coupon_id': cid,
                'name': meta['name'],
                'wavelength_nm': meta['wavelength_nm'],
                'table_name': meta['table_name'],
                'category': meta['category'],
                'description': meta['description'],
                'active': bonded is not None,
                'substrate_iface': bonded.substrate_iface if bonded else '',
                'stamp_hash': bonded.stamp_hash if bonded else '',
                'stamped_at': bonded.stamped_at if bonded else 0.0,
            })
        return rows
