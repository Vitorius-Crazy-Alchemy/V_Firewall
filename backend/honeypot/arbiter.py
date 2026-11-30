"""
Vitorius Firewall - Honeypot Collision Arbiter & Port Redirection
Validates port safety against legitimate system daemons, preventing collisions,
and orchestrates kernel-level packet redirection via firewalld / nftables.
"""

import shlex
import subprocess
import logging
from typing import Optional

logger = logging.getLogger('vitorius.honeypot.arbiter')


class HoneypotArbiter:
    """Arbitrates port allocation and manages firewalld kernel forwarding rules."""

    def __init__(self, firewall_core, scanner, monitor):
        self.core = firewall_core
        self.scanner = scanner
        self.monitor = monitor

    def is_port_in_use_by_system(self, port: int, proto: str = 'tcp') -> tuple[bool, str]:
        """
        Verify that NO legitimate local daemon or user app is listening on target port.
        Returns (is_in_use, service_name).
        """
        proto_l = proto.lower()
        # 1. Check ServiceAppScanner cached inventory (supports port ranges too)
        if self.scanner:
            for item in self.scanner.get_cached_items():
                if item.is_running:
                    for p_str, p_proto in item.ports:
                        if p_proto.lower() != proto_l:
                            continue
                        ps = str(p_str).strip()
                        if '-' in ps:
                            try:
                                lo, hi = (int(x) for x in ps.split('-', 1))
                                if lo <= port <= hi:
                                    return True, item.name
                            except ValueError:
                                pass
                        elif ps == str(port):
                            return True, item.name

        # 2. Check /proc/net and active connections from NetworkMonitor
        if self.monitor:
            for conn in self.monitor.get_cached_connections():
                conn_proto = getattr(conn, 'protocol', '').lower()
                if not conn_proto.startswith(proto_l):
                    continue
                is_listening = (
                    (proto_l == 'tcp' and conn.state == 'LISTEN')
                    or (proto_l == 'udp' and conn.state in ('LISTEN', 'ACTIVE', 'NONE') and not getattr(conn, 'remote_port', 0))
                )
                if is_listening and conn.local_port == port:
                    return True, conn.program or "Listening Process"

        # 3. Direct socket audit using 'ss' filtered by protocol
        try:
            ss_flag = '-Huln' if proto_l == 'udp' else '-Htln'
            res = subprocess.run(
                ['ss', ss_flag, f'sport = :{int(port)}'],
                capture_output=True, text=True, timeout=1.0
            )
            out = res.stdout.strip()
            if out:
                return True, "Active System Listener"
        except Exception:
            pass

        return False, ""

    def build_redirection_commands(self, active_decoys: list[dict], zone: str) -> list[str]:
        """Build batched firewall-cmd commands to redirect external ports to internal decoy ports."""
        commands = []
        q_zone = shlex.quote(zone)
        for decoy in active_decoys:
            ext_port = int(decoy['external_port'])
            int_port = int(decoy['internal_port'])
            proto = str(decoy.get('proto', 'tcp')).lower()
            if proto not in ('tcp', 'udp'):
                proto = 'tcp'

            # Ensure collision check passes
            in_use, svc = self.is_port_in_use_by_system(ext_port, proto)
            if in_use:
                logger.warning(f"Arbiter: Skipping port {ext_port} redirect — system service '{svc}' is listening!")
                continue

            # Open external port
            q_pp = shlex.quote(f"{ext_port}/{proto}")
            commands.append(f'firewall-cmd --zone={q_zone} --add-port={q_pp} 2>/dev/null || true')
            commands.append(f'firewall-cmd --permanent --zone={q_zone} --add-port={q_pp} 2>/dev/null || true')

            # Forward external port to unprivileged internal listener
            q_fwd = shlex.quote(f'port={ext_port}:proto={proto}:toport={int_port}')
            commands.append(f'firewall-cmd --zone={q_zone} --add-forward-port={q_fwd} 2>/dev/null || true')
            commands.append(f'firewall-cmd --permanent --zone={q_zone} --add-forward-port={q_fwd} 2>/dev/null || true')

        return commands

    def build_teardown_commands(self, active_decoys: list[dict], zone: str) -> list[str]:
        """Build batched firewall-cmd commands to remove port redirections and close decoy ports."""
        commands = []
        q_zone = shlex.quote(zone)
        for decoy in active_decoys:
            ext_port = int(decoy['external_port'])
            int_port = int(decoy['internal_port'])
            proto = str(decoy.get('proto', 'tcp')).lower()
            if proto not in ('tcp', 'udp'):
                proto = 'tcp'
            q_fwd = shlex.quote(f'port={ext_port}:proto={proto}:toport={int_port}')
            q_pp = shlex.quote(f'{ext_port}/{proto}')

            commands.append(f'firewall-cmd --zone={q_zone} --remove-forward-port={q_fwd} 2>/dev/null || true')
            commands.append(f'firewall-cmd --permanent --zone={q_zone} --remove-forward-port={q_fwd} 2>/dev/null || true')
            commands.append(f'firewall-cmd --zone={q_zone} --remove-port={q_pp} 2>/dev/null || true')
            commands.append(f'firewall-cmd --permanent --zone={q_zone} --remove-port={q_pp} 2>/dev/null || true')

        return commands

    def activate_redirections(self, active_decoys: list[dict], zone: str) -> tuple[bool, str]:
        if hasattr(self.core, '_can_use_helper') and self.core._can_use_helper():
            ops = []
            for decoy in active_decoys:
                ext_port = int(decoy['external_port'])
                int_port = int(decoy['internal_port'])
                proto = str(decoy.get('proto', 'tcp')).lower()
                if proto not in ('tcp', 'udp'):
                    proto = 'tcp'
                in_use, svc = self.is_port_in_use_by_system(ext_port, proto)
                if in_use:
                    logger.warning(f"Arbiter: Skipping port {ext_port} redirect — system service '{svc}' is listening!")
                    continue
                ops.append({'action': 'add_port', 'zone': zone, 'port': str(ext_port), 'protocol': proto, 'permanent': True, 'ignore_errors': True})
                ops.append({'action': 'add_forward_port', 'zone': zone, 'port': str(ext_port), 'protocol': proto, 'to_port': str(int_port), 'permanent': True, 'ignore_errors': True})
            if not ops:
                return True, "No active redirections required"
            ops.append({'action': 'reload', 'ignore_errors': True})
            return self.core.execute_structured(ops)
        commands = self.build_redirection_commands(active_decoys, zone)
        if not commands:
            return True, "No active redirections required"
        commands.append('firewall-cmd --reload 2>/dev/null || true')
        return self.core.execute_batch(commands)

    def deactivate_redirections(self, active_decoys: list[dict], zone: str) -> tuple[bool, str]:
        if hasattr(self.core, '_can_use_helper') and self.core._can_use_helper():
            ops = []
            for decoy in active_decoys:
                ext_port = int(decoy['external_port'])
                int_port = int(decoy['internal_port'])
                proto = str(decoy.get('proto', 'tcp')).lower()
                if proto not in ('tcp', 'udp'):
                    proto = 'tcp'
                ops.append({'action': 'remove_forward_port', 'zone': zone, 'port': str(ext_port), 'protocol': proto, 'to_port': str(int_port), 'permanent': True, 'ignore_errors': True})
                ops.append({'action': 'remove_port', 'zone': zone, 'port': str(ext_port), 'protocol': proto, 'permanent': True, 'ignore_errors': True})
            if not ops:
                return True, "No redirections to tear down"
            ops.append({'action': 'reload', 'ignore_errors': True})
            return self.core.execute_structured(ops)
        commands = self.build_teardown_commands(active_decoys, zone)
        if not commands:
            return True, "No redirections to tear down"
        commands.append('firewall-cmd --reload 2>/dev/null || true')
        return self.core.execute_batch(commands)
