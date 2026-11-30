"""
Vitorius Firewall - Photonic MTP Engine
Master orchestrator unifying:
  1. CoherenceGuard (Physical/link-layer optical tap, ARP shift & tunnel eclipse sensor)
  2. MtpCouponEngine (Atomic SHA-256 attested security coupons on Linux substrates)
  3. PhaseLockServer (HMAC-SHA256 epoch-hopping moving-target knock gate)
  4. WdmSpectralPolicer (nftables WDM spectral lane classification & attenuation)
"""

import logging
import threading
import time
from typing import Callable, Optional

from backend.photonic.coherence import CoherenceAlert, CoherenceGuard
from backend.photonic.coupons import MtpCouponEngine
from backend.photonic.phaselock import PhaseLockServer
from backend.photonic.wavelength import WdmSpectralPolicer

logger = logging.getLogger('vitorius.photonic.engine')


class PhotonicMtpEngine:
    """Master controller for V Firewall's Photonic MTP security architecture."""

    def __init__(
        self,
        firewall_core,
        fw_logger=None,
        monitor=None,
        lease_manager=None,
        quarantine_engine=None,
        profile_mgr=None,
        notify_callback: Optional[Callable[[str, bool], None]] = None,
    ):
        self.core = firewall_core
        self.fw_logger = fw_logger
        self.monitor = monitor
        self.lease_manager = lease_manager
        self.quarantine = quarantine_engine
        self.profile_mgr = profile_mgr
        self.notify = notify_callback
        self.ids_ledger = None

        self._lock = threading.RLock()
        self._alert_cooldowns: dict[tuple[str, str], float] = {}

        self.coherence = CoherenceGuard()
        self.coupons = MtpCouponEngine(firewall_core=self.core)
        self.wdm = WdmSpectralPolicer(firewall_core=self.core)

        epoch_sec = profile_mgr.get_setting('photonic_phaselock_epoch_sec', 30) if profile_mgr else 30
        lease_min = profile_mgr.get_setting('photonic_phaselock_lease_minutes', 15) if profile_mgr else 15
        ports = profile_mgr.get_setting('photonic_phaselock_ports', [22, 9090]) if profile_mgr else [22, 9090]

        def _phaselock_notify(msg: str):
            if self.notify:
                self.notify(msg, False)

        self.phaselock = PhaseLockServer(
            lease_manager=self.lease_manager,
            quarantine_engine=self.quarantine,
            fw_logger=self.fw_logger,
            notify_callback=_phaselock_notify,
            epoch_sec=epoch_sec,
            lease_minutes=lease_min,
            protected_ports=ports,
        )

        self.coherence_enabled = (
            bool(profile_mgr.get_setting('photonic_coherence_enabled', True)) if profile_mgr else True
        )
        self.auto_vpn_lock = (
            bool(profile_mgr.get_setting('photonic_auto_vpn_lock', False)) if profile_mgr else False
        )
        self.prism_refract = (
            bool(profile_mgr.get_setting('photonic_prism_refract', True)) if profile_mgr else True
        )

        # Auto-start unprivileged Phase-Lock gate if enabled in saved settings
        if profile_mgr and profile_mgr.get_setting('photonic_phaselock_enabled', False):
            self.phaselock.start()

        # Perform initial passive coherence baseline sample (unprivileged sysfs read)
        if self.coherence_enabled:
            self.coherence.sample()

    def sample_coherence(self) -> tuple[list, list[CoherenceAlert], float]:
        """Run a coherence sensor sweep, emit throttled alerts, and log telemetry."""
        if not self.coherence_enabled:
            return [], [], 100.0

        snapshots, alerts, global_score = self.coherence.sample()
        now = time.time()

        # Keep WDM aware of active tunnel interfaces
        tunnels = [s.iface for s in snapshots if s.kind == 'tunnel' and s.is_up]
        self.wdm.set_tunnel_interfaces(tunnels)

        for alert in alerts:
            key = (alert.alert_type, alert.iface)
            with self._lock:
                last = self._alert_cooldowns.get(key, 0.0)
                if (now - last) < 45.0:
                    continue
                self._alert_cooldowns[key] = now

            ev_type = (
                'photonic_tunnel_eclipse'
                if alert.alert_type == 'PHOTON_TUNNEL_ECLIPSE'
                else 'photonic_tap_alert'
            )
            if self.fw_logger:
                self.fw_logger.log_event(ev_type, alert.severity, alert.description, extra=alert.details)
            if self.ids_ledger is not None:
                try:
                    self.ids_ledger.ingest_external(
                        layer='photonic',
                        classification=alert.alert_type or ev_type,
                        severity=alert.severity or 'alert',
                        src_ip=f"iface:{alert.iface}" if alert.iface else "photonic:bus",
                        dst_port=0,
                        protocol='OPTIC',
                        in_iface=alert.iface or '',
                        details=alert.description,
                        threat_score=85 if alert.severity in ('critical', 'alert') else 50,
                        rule_marker=ev_type,
                    )
                except Exception as e:
                    logger.debug(f"IDS ledger ingest error (photonic coherence): {e}")
            if self.notify:
                is_crit = alert.severity in ('critical', 'alert')
                self.notify(f"💠 Photonic Guard: {alert.description}", is_crit)

        return snapshots, alerts, global_score

    def stamp_coupon(self, coupon_id: str, substrate_iface: str = '') -> tuple[bool, str]:
        ok, msg, stamped = self.coupons.stamp_coupon(coupon_id, substrate_iface)
        if ok and stamped:
            if self.fw_logger:
                self.fw_logger.log_event(
                    'photonic_coupon_transfer',
                    'info',
                    f"MTP Coupon '{stamped.name}' ({stamped.wavelength_nm}nm) bonded to '{stamped.substrate_iface}' [sha256:{stamped.stamp_hash[:12]}]",
                )
            self._persist_active_coupons()
        return ok, msg

    def peel_coupon(self, coupon_id: str) -> tuple[bool, str]:
        ok, msg = self.coupons.peel_coupon(coupon_id)
        if ok:
            if self.fw_logger:
                self.fw_logger.log_event(
                    'photonic_coupon_transfer',
                    'info',
                    f"MTP Coupon '{coupon_id}' detached from kernel substrate",
                )
            self._persist_active_coupons()
        return ok, msg

    def transfer_coupon(self, coupon_id: str, target_iface: str) -> tuple[bool, str]:
        ok, msg, stamped = self.coupons.transfer_coupon(coupon_id, target_iface)
        if ok and stamped:
            if self.fw_logger:
                self.fw_logger.log_event(
                    'photonic_coupon_transfer',
                    'info',
                    f"MTP Coupon '{stamped.name}' transferred to substrate '{stamped.substrate_iface}'",
                )
            self._persist_active_coupons()
        return ok, msg

    def _persist_active_coupons(self):
        if self.profile_mgr:
            active_list = [
                {'coupon_id': cid, 'substrate': c.substrate_iface}
                for cid, c in self.coupons.stamped.items()
            ]
            self.profile_mgr.update_settings({'photonic_active_coupons': active_list})

    def set_phaselock_enabled(self, enabled: bool):
        if enabled:
            self.phaselock.start()
        else:
            self.phaselock.stop()
        if self.profile_mgr:
            self.profile_mgr.update_settings({'photonic_phaselock_enabled': bool(enabled)})

    def update_phaselock_config(
        self,
        epoch_sec: Optional[int] = None,
        lease_minutes: Optional[int] = None,
        protected_ports: Optional[list[int]] = None,
    ):
        updates = {}
        if epoch_sec is not None:
            self.phaselock.set_epoch_sec(int(epoch_sec))
            updates['photonic_phaselock_epoch_sec'] = self.phaselock.epoch_sec
        if lease_minutes is not None:
            self.phaselock.lease_minutes = max(1, min(120, int(lease_minutes)))
            updates['photonic_phaselock_lease_minutes'] = self.phaselock.lease_minutes
        if protected_ports is not None:
            self.phaselock.set_protected_ports(protected_ports)
            updates['photonic_phaselock_ports'] = sorted(self.phaselock.protected_ports)
        if updates and self.profile_mgr:
            self.profile_mgr.update_settings(updates)

    def set_wdm_enabled(self, enabled: bool) -> tuple[bool, str]:
        if enabled:
            snaps, _, _ = self.coherence.get_latest()
            tunnels = [s.iface for s in snaps if s.kind == 'tunnel' and s.is_up]
            ok, msg = self.wdm.activate(tunnel_ifaces=tunnels)
        else:
            ok, msg = self.wdm.deactivate()
        if ok and self.profile_mgr:
            self.profile_mgr.update_settings({'photonic_wdm_enabled': bool(enabled)})
        return ok, msg

    def refract_ip(self, ip: str) -> tuple[bool, str]:
        ok, msg = self.wdm.refract_ip(ip, apply_if_active=True)
        if ok and self.fw_logger:
            self.fw_logger.log_event('ip_blocked', 'alert', f"Photonic Prism refracted {ip} to λ3 Dark Sinkhole")
        if ok and self.ids_ledger is not None:
            try:
                self.ids_ledger.ingest_external(
                    layer='photonic',
                    classification='photonic_refract',
                    severity='alert',
                    src_ip=ip,
                    dst_port=0,
                    protocol='WDM-λ3',
                    details=f"Photonic Prism refracted {ip} to λ3 Dark Sinkhole",
                    threat_score=90,
                    rule_marker='PHOTONIC_PRISM_REFRACT',
                )
            except Exception as e:
                logger.debug(f"IDS ledger ingest error (refract): {e}")
        return ok, msg

    def get_status(self) -> dict:
        snaps, score, alerts = self.coherence.get_latest()
        if not snaps and self.coherence_enabled:
            snaps, _, score = self.sample_coherence()
            _, _, alerts = self.coherence.get_latest()

        coupons = self.coupons.get_catalog_status()
        active_coupons = sum(1 for c in coupons if c['active'])
        phaselock_status = self.phaselock.get_status()
        lanes = self.wdm.get_lane_telemetry(monitor=self.monitor)

        return {
            'coherence_enabled': self.coherence_enabled,
            'coherence_score': score,
            'interfaces': [s.to_dict() for s in snaps],
            'recent_alerts': [
                {
                    'alert_type': a.alert_type,
                    'severity': a.severity,
                    'iface': a.iface,
                    'description': a.description,
                    'timestamp': a.timestamp,
                }
                for a in alerts[:10]
            ],
            'coupons': coupons,
            'active_coupons_count': active_coupons,
            'phaselock': phaselock_status,
            'wdm_enabled': self.wdm.enabled,
            'wdm_lanes': lanes,
            'dark_ips': sorted(self.wdm.dark_ips),
            'attenuated_iface': self.wdm.attenuated_iface,
            'auto_vpn_lock': self.auto_vpn_lock,
            'prism_refract': self.prism_refract,
        }

    def shutdown(self):
        """Stop unprivileged Photonic listeners cleanly on exit."""
        try:
            self.phaselock.stop()
        except Exception:
            pass
