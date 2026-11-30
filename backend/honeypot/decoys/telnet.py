"""
Vitorius Firewall - Synthetic Telnet Decoy
Emulates an interactive Linux Telnet login session,
harvests attacker credentials, and displays authentic system banners.
"""

import asyncio
import re
import logging
from backend.honeypot.decoys.base import BaseDecoy

logger = logging.getLogger('vitorius.honeypot.telnet')

_TELNET_IAC_RE = re.compile(rb'\xff\xfa.*?\xff\xf0|\xff[\xfb-\xfe].|\xff.', re.DOTALL)


def _clean_telnet_input(raw: bytes) -> str:
    stripped = _TELNET_IAC_RE.sub(b'', raw)
    return ''.join(ch for ch in stripped.decode('utf-8', errors='ignore').strip() if ch.isprintable())


class TelnetDecoy(BaseDecoy):
    """Synthetic Telnet IoT and terminal decoy."""

    def __init__(self, quarantine_engine, internal_port: int = 12023, external_port: int = 23, morpher=None):
        super().__init__(
            name='Telnet',
            internal_port=internal_port,
            external_port=external_port,
            quarantine_engine=quarantine_engine,
            timeout_sec=20.0
        )
        self.morpher = morpher

    async def handle_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        client_ip: str,
        client_port: int
    ):
        # Record initial probe
        self.quarantine.record_interaction(
            ip=client_ip,
            source_port=client_port,
            target_port=self.external_port,
            decoy_name='Telnet',
            event_type='port_probe',
            details="Connected to Telnet terminal port",
            payload={}
        )

        # 1. Send Telnet IAC negotiations (WILL ECHO, WILL SGA)
        writer.write(b'\xff\xfb\x01\xff\xfb\x03')
        # 2. Send login banner (morphed if configured)
        persona_banner = self.morpher.get_banner('telnet') if self.morpher else "Fedora Linux 41 (Server Edition) - Kernel 6.11.4-200.fc41.x86_64"
        banner = (
            f"\r\n{persona_banner}\r\n\r\nvitorius-node01 login: ".encode('utf-8')
        )
        writer.write(banner)
        await writer.drain()

        # 3. Read username
        user_line = await reader.readline()
        if not user_line:
            return
        username = _clean_telnet_input(user_line)

        # 4. Prompt for Password
        writer.write(b"Password: ")
        await writer.drain()

        # 5. Read password
        pass_line = await reader.readline()
        password = _clean_telnet_input(pass_line) if pass_line else ""

        # 6. Record harvested credentials
        self.quarantine.record_interaction(
            ip=client_ip,
            source_port=client_port,
            target_port=self.external_port,
            decoy_name='Telnet',
            event_type='credential_attempt',
            details=f"Telnet authentication attempt (user: '{username}')",
            payload={'credentials': {'service': 'telnet', 'username': username, 'password': password}}
        )

        # 7. Reject and close
        writer.write(b"\r\nLogin incorrect\r\n\r\n")
        await writer.drain()
