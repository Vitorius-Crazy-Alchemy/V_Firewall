"""
Vitorius Firewall - Photonic Phase-Lock (Moving-Target Port-Hopping Gate)
Implements time-synchronized, HMAC-SHA256 authenticated single-packet port-knocking
over an unprivileged rotating UDP wavelength port. Valid knocks mint temporary
inbound firewall leases via EphemeralLeaseManager; unauthorized probes feed into
QuarantineEngine for Prism Refraction.
"""

import asyncio
import hashlib
import hmac
import ipaddress
import logging
import os
import secrets
import socket
import struct
import threading
import time
from pathlib import Path
from typing import Callable, Optional

logger = logging.getLogger('vitorius.photonic.phaselock')

KNOCK_STRUCT = struct.Struct('!4sBQHB16s32s')  # 64 bytes
ACK_STRUCT = struct.Struct('!4sB8sH32s')       # 47 bytes
KNOCK_MAGIC = b'VFWP'
ACK_MAGIC = b'VFWA'
PROTOCOL_VERSION = 1

DEFAULT_PORT_MIN = 32000
DEFAULT_PORT_MAX = 60998


def compute_phase_port(
    seed: bytes,
    epoch: int,
    port_min: int = DEFAULT_PORT_MIN,
    port_max: int = DEFAULT_PORT_MAX,
) -> int:
    """Derive the deterministic wavelength UDP port for a given optical seed and epoch."""
    digest = hmac.new(seed, f"VFW-PHOTON-PORT:{int(epoch)}".encode('ascii'), hashlib.sha256).digest()
    span = max(1, (port_max - port_min + 1))
    return port_min + (int.from_bytes(digest[:4], 'big') % span)


def build_knock_packet(
    seed: bytes,
    target_port: int,
    protocol: str = 'tcp',
    epoch: Optional[int] = None,
    epoch_sec: int = 30,
    nonce: Optional[bytes] = None,
) -> tuple[bytes, int]:
    """Construct a signed 64-byte Photonic Phase-Lock knock packet. Returns (packet, epoch)."""
    if epoch is None:
        epoch = int(time.time() // max(5, int(epoch_sec)))
    proto_code = 1 if str(protocol).lower().strip() == 'udp' else 0
    nonce_bytes = nonce if (nonce and len(nonce) == 16) else secrets.token_bytes(16)
    body = struct.pack('!4sBQHB16s', KNOCK_MAGIC, PROTOCOL_VERSION, int(epoch), int(target_port), proto_code, nonce_bytes)
    tag = hmac.new(seed, b'VFW-PHOTON-KNOCK:' + body, hashlib.sha256).digest()
    return body + tag, int(epoch)


def parse_and_verify_ack(seed: bytes, data: bytes) -> Optional[dict]:
    """Verify a signed 47-byte Phase-Lock ACK response."""
    if not data or len(data) != ACK_STRUCT.size:
        return None
    magic, ver, lease_raw, ttl_sec, tag = ACK_STRUCT.unpack(data)
    if magic != ACK_MAGIC or ver != PROTOCOL_VERSION:
        return None
    expected = hmac.new(seed, b'VFW-PHOTON-ACK:' + data[:-32], hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        return None
    lease_id = lease_raw.rstrip(b'\x00').decode('ascii', errors='ignore')
    return {'lease_id': lease_id, 'ttl_sec': ttl_sec}


def send_phase_knock(
    seed: bytes,
    host: str,
    target_port: int,
    protocol: str = 'tcp',
    epoch_sec: int = 30,
    timeout: float = 1.5,
    port_override: Optional[int] = None,
) -> tuple[bool, int, str]:
    """Send an authenticated Photonic Phase-Lock knock and await signed ACK."""
    pkt, epoch = build_knock_packet(seed, target_port=target_port, protocol=protocol, epoch_sec=epoch_sec)
    knock_port = int(port_override) if port_override else compute_phase_port(seed, epoch)

    family = socket.AF_INET6 if ':' in str(host) else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(pkt, (host, knock_port))
        try:
            resp, _ = sock.recvfrom(256)
            ack = parse_and_verify_ack(seed, resp)
            if ack:
                return True, knock_port, f"Lease {ack['lease_id']} granted for {ack['ttl_sec']}s"
            return False, knock_port, "Invalid Phase-Lock ACK signature"
        except socket.timeout:
            return False, knock_port, "No ACK received within timeout (port closed or rejected)"
    except Exception as e:
        return False, knock_port, str(e)
    finally:
        sock.close()


class _PhaseUdpProtocol(asyncio.DatagramProtocol):
    def __init__(self, server: 'PhaseLockServer'):
        self.server = server
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data: bytes, addr):
        self.server._handle_datagram(data, addr, self.transport)


class PhaseLockServer:
    """Epoch-rotating UDP gatekeeper that authenticates Phase-Lock knocks and mints leases."""

    def __init__(
        self,
        lease_manager=None,
        quarantine_engine=None,
        fw_logger=None,
        notify_callback: Optional[Callable[[str], None]] = None,
        seed_file: Optional[Path] = None,
        epoch_sec: int = 30,
        lease_minutes: int = 15,
        protected_ports: Optional[list[int]] = None,
        bind_host: str = '0.0.0.0',
    ):
        self.lease_manager = lease_manager
        self.quarantine = quarantine_engine
        self.fw_logger = fw_logger
        self.notify = notify_callback
        self.epoch_sec = max(5, min(300, int(epoch_sec)))
        self.lease_minutes = max(1, min(120, int(lease_minutes)))
        self.protected_ports: set[int] = set(int(p) for p in (protected_ports or [22, 9090]) if 1 <= int(p) <= 65535)
        self.bind_host = bind_host

        if seed_file:
            self.seed_file = Path(seed_file)
        else:
            try:
                self.seed_file = Path.home() / '.config' / 'v-firewall' / 'photonic_seed.key'
            except OSError:
                self.seed_file = Path(__file__).resolve().parent.parent.parent / '.storage' / 'photonic_seed.key'

        self._lock = threading.RLock()
        self._seed: bytes = self._load_or_create_seed()
        self._seen_nonces: dict[bytes, float] = {}
        self._unlock_count = 0
        self._rejected_count = 0

        self._running = False
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._loop_ready = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._transports: dict[int, tuple[int, asyncio.DatagramTransport]] = {}  # epoch -> (port, transport)

    def _load_or_create_seed(self) -> bytes:
        try:
            if self.seed_file.is_file():
                raw = bytes.fromhex(self.seed_file.read_text(encoding='utf-8').strip())
                if len(raw) == 32:
                    return raw
        except Exception:
            pass

        seed = secrets.token_bytes(32)
        self._save_seed(seed)
        return seed

    def _save_seed(self, seed: bytes):
        try:
            self.seed_file.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(str(self.seed_file), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(fd, (seed.hex() + '\n').encode('ascii'))
            finally:
                os.close(fd)
        except Exception as e:
            logger.debug(f"Could not save photonic seed key: {e}")

    def rotate_seed(self) -> str:
        """Generate and persist a fresh 256-bit master optical seed."""
        new_seed = secrets.token_bytes(32)
        with self._lock:
            self._seed = new_seed
            self._seen_nonces.clear()
        self._save_seed(new_seed)
        if self._running and self._loop and self._loop.is_running():
            asyncio.run_coroutine_threadsafe(self._sync_epoch_sockets(force=True), self._loop)
        return new_seed.hex()

    def get_seed_bytes(self) -> bytes:
        with self._lock:
            return self._seed

    def get_seed_hex(self) -> str:
        with self._lock:
            return self._seed.hex()

    def get_current_epoch(self, now: Optional[float] = None) -> tuple[int, int, int]:
        """Return (epoch_index, active_port, seconds_remaining)."""
        cur = now if now is not None else time.time()
        ep = int(cur // self.epoch_sec)
        rem = max(1, int(self.epoch_sec - (cur % self.epoch_sec)))
        port = compute_phase_port(self.get_seed_bytes(), ep)
        return ep, port, rem

    def set_protected_ports(self, ports: list[int]):
        with self._lock:
            self.protected_ports = set(int(p) for p in ports if 1 <= int(p) <= 65535)

    def set_epoch_sec(self, epoch_sec: int):
        with self._lock:
            self.epoch_sec = max(5, min(300, int(epoch_sec)))
        if self._running and self._loop and self._loop.is_running():
            asyncio.run_coroutine_threadsafe(self._sync_epoch_sockets(force=True), self._loop)

    def verify_knock(self, data: bytes, now: Optional[float] = None) -> tuple[bool, str, Optional[dict]]:
        """Verify knock packet signature, epoch window, anti-replay nonce, and port allowlist."""
        if not data or len(data) != KNOCK_STRUCT.size:
            return False, "invalid_packet_size", None

        magic, ver, pkt_epoch, target_port, proto_code, nonce, tag = KNOCK_STRUCT.unpack(data)
        if magic != KNOCK_MAGIC or ver != PROTOCOL_VERSION:
            return False, "invalid_header", None

        cur_ts = now if now is not None else time.time()
        cur_epoch = int(cur_ts // self.epoch_sec)
        if abs(int(pkt_epoch) - cur_epoch) > 1:
            return False, "epoch_desync", None

        seed = self.get_seed_bytes()
        expected = hmac.new(seed, b'VFW-PHOTON-KNOCK:' + data[:-32], hashlib.sha256).digest()
        if not hmac.compare_digest(tag, expected):
            return False, "hmac_mismatch", None

        with self._lock:
            cutoff = cur_ts - (self.epoch_sec * 3)
            if len(self._seen_nonces) > 2048:
                self._seen_nonces = {k: ts for k, ts in self._seen_nonces.items() if ts >= cutoff}
            if nonce in self._seen_nonces:
                return False, "replay_detected", None
            if target_port not in self.protected_ports:
                return False, "port_not_protected", None
            self._seen_nonces[nonce] = cur_ts

        proto = 'udp' if proto_code == 1 else 'tcp'
        return True, "ok", {'target_port': target_port, 'protocol': proto, 'epoch': pkt_epoch}

    def _build_ack_packet(self, lease_id: str, ttl_sec: int) -> bytes:
        seed = self.get_seed_bytes()
        lid_bytes = lease_id.encode('ascii', errors='ignore')[:8].ljust(8, b'\x00')
        clamped_ttl = max(0, min(65535, int(ttl_sec)))
        body = struct.pack('!4sB8sH', ACK_MAGIC, PROTOCOL_VERSION, lid_bytes, clamped_ttl)
        tag = hmac.new(seed, b'VFW-PHOTON-ACK:' + body, hashlib.sha256).digest()
        return body + tag

    def _handle_datagram(self, data: bytes, addr, transport):
        peer_ip = addr[0]
        peer_port = int(addr[1])
        try:
            ip_obj = ipaddress.ip_address(peer_ip)
            if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped:
                peer_ip = str(ip_obj.ipv4_mapped)
        except ValueError:
            pass

        ok, reason, parsed = self.verify_knock(data)
        if not ok or not parsed:
            with self._lock:
                self._rejected_count += 1
            if self.quarantine:
                local_port = 0
                if transport:
                    try:
                        local_port = int(transport.get_extra_info('sockname')[1])
                    except Exception:
                        pass
                self.quarantine.record_interaction(
                    ip=peer_ip,
                    source_port=peer_port,
                    target_port=local_port,
                    decoy_name='Photon-PhaseLock',
                    event_type='photonic_phase_probe',
                    details=f"Rejected Phase-Lock datagram ({reason})",
                    payload={'reason': reason},
                )
            return

        target_port = parsed['target_port']
        proto = parsed['protocol']
        lease_id = 'local'
        ttl_sec = self.lease_minutes * 60

        if self.lease_manager:
            lease = self.lease_manager.grant_lease(
                target_ip=peer_ip,
                target_port=target_port,
                protocol=proto,
                duration_minutes=self.lease_minutes,
                summary=f"PhaseLock ({proto}/{target_port})",
                direction='inbound',
            )
            lease_id = lease.lease_id
            ttl_sec = lease.duration_sec

        with self._lock:
            self._unlock_count += 1

        if self.fw_logger:
            self.fw_logger.log_event(
                'photonic_phase_unlock',
                'info',
                f"Photonic Phase-Lock unlocked {proto}/{target_port} for {peer_ip} ({self.lease_minutes}m, lease {lease_id})",
            )
        if self.notify:
            try:
                self.notify(f"⚡ Phase-Lock unlocked {proto}/{target_port} for {peer_ip} ({self.lease_minutes}m)")
            except Exception:
                pass

        if transport:
            try:
                transport.sendto(self._build_ack_packet(lease_id, ttl_sec), addr)
            except Exception:
                pass

    def start(self):
        with self._lock:
            if self._running:
                return
            self._running = True
            self._loop_ready.clear()
            self._thread = threading.Thread(target=self._run_loop, daemon=True, name='photon-phaselock')
            self._thread.start()
        self._loop_ready.wait(timeout=2.0)

    def stop(self):
        with self._lock:
            if not self._running:
                return
            self._running = False
        self._loop_ready.wait(timeout=1.0)
        if self._loop and self._loop.is_running():
            try:
                fut = asyncio.run_coroutine_threadsafe(self._close_all_transports(), self._loop)
                fut.result(timeout=1.5)
            except Exception:
                pass
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)

    def _run_loop(self):
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        self._loop_ready.set()
        try:
            self._loop.run_until_complete(self._epoch_supervisor())
        except Exception:
            pass
        finally:
            try:
                self._loop.run_until_complete(self._close_all_transports())
                self._loop.close()
            except Exception:
                pass

    async def _epoch_supervisor(self):
        await self._sync_epoch_sockets(force=True)
        while self._running:
            await asyncio.sleep(0.5)
            if not self._running:
                break
            await self._sync_epoch_sockets(force=False)

    async def _sync_epoch_sockets(self, force: bool = False):
        if not self._loop:
            return
        cur_epoch = int(time.time() // self.epoch_sec)
        desired_epochs = [cur_epoch, cur_epoch - 1]
        if force:
            await self._close_all_transports()

        # Close expired epochs
        for ep in list(self._transports.keys()):
            if ep not in desired_epochs:
                _, tr = self._transports.pop(ep)
                try:
                    tr.close()
                except Exception:
                    pass

        # Bind missing desired epochs
        seed = self.get_seed_bytes()
        for ep in desired_epochs:
            if ep in self._transports:
                continue
            port = compute_phase_port(seed, ep)
            try:
                tr, _ = await self._loop.create_datagram_endpoint(
                    lambda: _PhaseUdpProtocol(self),
                    local_addr=(self.bind_host, port),
                )
                self._transports[ep] = (port, tr)
                logger.debug(f"Phase-Lock bound epoch {ep} on UDP {self.bind_host}:{port}")
            except Exception as e:
                logger.debug(f"Could not bind Phase-Lock UDP port {port}: {e}")

    async def _close_all_transports(self):
        for _, tr in self._transports.values():
            try:
                tr.close()
            except Exception:
                pass
        self._transports.clear()

    def test_self_knock(self, target_port: Optional[int] = None) -> tuple[bool, int, str]:
        """Run an end-to-end loopback knock verification against the active Phase-Lock listener."""
        if not self._running:
            return False, 0, "Phase-Lock gate is not running"
        port_to_test = target_port or (sorted(self.protected_ports)[0] if self.protected_ports else 22)
        cur_epoch, expected_udp_port, _ = self.get_current_epoch()
        bound_port = self._transports.get(cur_epoch, (expected_udp_port, None))[0]
        return send_phase_knock(
            seed=self.get_seed_bytes(),
            host='127.0.0.1',
            target_port=port_to_test,
            protocol='tcp',
            epoch_sec=self.epoch_sec,
            timeout=1.5,
            port_override=bound_port,
        )

    def is_running(self) -> bool:
        return self._running

    def get_status(self) -> dict:
        ep, port, rem = self.get_current_epoch()
        bound_ports = sorted(p for p, _ in self._transports.values())
        return {
            'running': self._running,
            'epoch': ep,
            'epoch_sec': self.epoch_sec,
            'active_port': port,
            'seconds_remaining': rem,
            'bound_ports': bound_ports,
            'protected_ports': sorted(self.protected_ports),
            'lease_minutes': self.lease_minutes,
            'unlock_count': self._unlock_count,
            'rejected_count': self._rejected_count,
            'seed_fingerprint': hashlib.sha256(self.get_seed_bytes()).hexdigest()[:16],
        }
