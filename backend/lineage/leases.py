"""
Vitorius Firewall - Ephemeral Temporal Network Lease Manager
Grants self-destructing, time-bounded firewall authorizations (Option 2: 15-minute preset),
automatically reaping kernel rules and severing sockets upon lease expiration.
"""

import ipaddress
import os
import subprocess
import threading
import time
import uuid
import logging
from dataclasses import dataclass
from typing import Optional, Callable

logger = logging.getLogger('vitorius.lineage.leases')


@dataclass
class EphemeralLease:
    lease_id: str
    target_ip: str
    target_port: int
    protocol: str
    pid: int
    pgid: int
    duration_sec: int
    created_at: float
    expires_at: float
    summary: str
    rule_spec: str
    zone: str
    direction: str = 'outbound'

    @property
    def is_process_lifetime(self) -> bool:
        return self.duration_sec == 0 and self.pid > 0

    @property
    def remaining_sec(self) -> int:
        if self.is_process_lifetime:
            return 0
        return max(0, int(self.expires_at - time.time()))

    def to_dict(self) -> dict:
        rem = self.remaining_sec
        if self.is_process_lifetime:
            rem_fmt = f"PID {self.pid} active"
        else:
            mins = rem // 60
            secs = rem % 60
            rem_fmt = f"{mins:02d}:{secs:02d}"
        return {
            'lease_id': self.lease_id,
            'target_ip': self.target_ip,
            'target_port': self.target_port,
            'protocol': self.protocol,
            'pid': self.pid,
            'pgid': self.pgid,
            'duration_sec': self.duration_sec,
            'remaining_sec': rem,
            'remaining_formatted': rem_fmt,
            'summary': self.summary,
            'zone': self.zone,
            'direction': self.direction,
        }


class EphemeralLeaseManager:
    """Manages self-destructing temporary network rules."""

    PRESETS = {
        'option_1_5m': 300,        # Option 1: 5 minutes
        'option_2_15m': 900,       # Option 2 (Primary Default): 15 minutes
        'option_3_1h': 3600,       # Option 3: 1 hour
        'option_4_proc': 0,        # Option 4: Process Lifetime
    }

    def __init__(
        self,
        firewall_core,
        fw_logger=None,
        notify_callback: Optional[Callable[[str], None]] = None,
        on_reap_callback: Optional[Callable[[str, int], None]] = None,
    ):
        self.core = firewall_core
        self.fw_logger = fw_logger
        self.notify = notify_callback
        self.on_reap = on_reap_callback
        self._lock = threading.RLock()
        self.active_leases: dict[str, EphemeralLease] = {}

    def grant_lease(
        self,
        target_ip: str,
        target_port: int,
        protocol: str = 'tcp',
        pid: int = 0,
        pgid: int = 0,
        duration_minutes: int = 15,  # Option 2 Default: 15 minutes
        summary: str = "",
        zone: Optional[str] = None,
        direction: str = 'outbound',
    ) -> EphemeralLease:
        """
        Grants a temporary network authorization.
        Default duration is 15 minutes (Option 2); duration_minutes=0 with pid>0 binds to process lifetime.
        """
        if zone:
            target_zone = zone
        elif self.core and getattr(self.core, 'is_running', lambda: False)():
            try:
                target_zone = self.core.get_default_zone()
            except Exception:
                target_zone = 'public'
        else:
            target_zone = 'public'

        try:
            addr = ipaddress.ip_address(target_ip.strip())
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
                addr = addr.ipv4_mapped
            target_ip = str(addr)
            family = 'ipv6' if addr.version == 6 else 'ipv4'
        except ValueError:
            family = 'ipv4'
        protocol = protocol.lower().strip()
        if protocol not in ('tcp', 'udp', 'sctp', 'dccp'):
            protocol = 'tcp'
        port_num = max(1, min(65535, int(target_port)))

        lease_id = str(uuid.uuid4())[:8]
        now = time.time()
        if duration_minutes == 0 and pid > 0:
            duration_sec = 0
            expires_at = 0.0
        else:
            duration_sec = duration_minutes * 60 if duration_minutes > 0 else 900
            expires_at = now + duration_sec

        # Construct runtime rich rule (permanent=False so it leaves no footprint on reboot)
        dir_clean = 'inbound' if str(direction).lower() == 'inbound' else 'outbound'
        addr_attr = 'source' if dir_clean == 'inbound' else 'destination'
        rule = f'rule family="{family}" {addr_attr} address="{target_ip}" port port="{port_num}" protocol="{protocol}" accept'
        if self.core and getattr(self.core, 'is_running', lambda: False)():
            try:
                self.core.add_rich_rule(target_zone, rule, permanent=False)
            except Exception as e:
                logger.debug(f"Could not inject runtime rich rule: {e}")

        lease = EphemeralLease(
            lease_id=lease_id,
            target_ip=target_ip,
            target_port=port_num,
            protocol=protocol,
            pid=pid,
            pgid=pgid,
            duration_sec=duration_sec,
            created_at=now,
            expires_at=expires_at,
            summary=summary or f"{target_ip}:{target_port}",
            rule_spec=rule,
            zone=target_zone,
            direction=dir_clean,
        )

        with self._lock:
            self.active_leases[lease_id] = lease
        dur_label = "process lifetime" if duration_sec == 0 else f"{duration_minutes}m"
        logger.info(f"Ephemeral Lease [{lease_id}] granted ({dur_label}) to {target_ip}:{target_port} ({summary}).")

        if self.fw_logger:
            self.fw_logger.log_event(
                event_type='rule_added',
                severity='info',
                details=f"Ephemeral lease granted ({dur_label}) for '{summary}' to {target_ip}:{target_port}"
            )

        if self.notify:
            self.notify(f"⏳ Ephemeral lease granted ({dur_label}) for {summary or target_ip}")

        return lease

    def revoke_lease(self, lease_id: str) -> bool:
        """Atomically remove kernel rich rule and sever sockets."""
        with self._lock:
            lease = self.active_leases.pop(lease_id, None)
        if not lease:
            return False

        # Remove runtime rule from firewalld
        if self.core and getattr(self.core, 'is_running', lambda: False)():
            try:
                self.core.remove_rich_rule(lease.zone, lease.rule_spec, permanent=False)
            except Exception:
                pass

        # Sever lingering sockets immediately
        port_expr = f'sport = :{lease.target_port}' if lease.direction == 'inbound' else f'dport = :{lease.target_port}'
        try:
            subprocess.run(
                ['ss', '-K', 'dst', lease.target_ip, port_expr],
                capture_output=True, timeout=2.0
            )
        except Exception:
            pass

        if self.on_reap:
            try:
                self.on_reap(lease.target_ip, lease.target_port)
            except Exception:
                pass

        logger.info(f"Ephemeral Lease [{lease_id}] reaped and sockets severed for {lease.target_ip}:{lease.target_port}")
        return True

    def check_and_reap_expired(self) -> list[str]:
        """Scans active leases and reaps any whose time has expired or whose bound process exited."""
        now = time.time()
        expired_ids = []
        with self._lock:
            items = list(self.active_leases.items())

        for l_id, lease in items:
            if lease.is_process_lifetime:
                if not os.path.exists(f'/proc/{lease.pid}'):
                    expired_ids.append(l_id)
            elif now >= lease.expires_at:
                expired_ids.append(l_id)

        for l_id in expired_ids:
            with self._lock:
                lease = self.active_leases.get(l_id)
            desc = lease.summary if lease else l_id
            self.revoke_lease(l_id)
            if self.fw_logger:
                self.fw_logger.log_event(
                    event_type='rule_removed',
                    severity='info',
                    details=f"Ephemeral lease [{l_id}] expired. Rules reaped and sockets severed for '{desc}'"
                )
            if self.notify:
                self.notify(f"⏳ Ephemeral lease expired: access severed for {desc}")

        return expired_ids

    def get_active_leases(self) -> list[dict]:
        with self._lock:
            return [l.to_dict() for l in self.active_leases.values()]
