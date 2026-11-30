"""
Vitorius Firewall - Photonic MTP Subsystem
Implements Micro-Transfer Photonic (MTP) Coupons, Optical Coherence & Tap Guard,
Photonic Phase-Lock Moving-Target Port Hopping, and WDM Spectral Lane Policing.
"""

from backend.photonic.coherence import CoherenceAlert, CoherenceGuard, InterfaceCoherence
from backend.photonic.coupons import COUPON_CATALOG, MtpCouponEngine, StampedCoupon
from backend.photonic.engine import PhotonicMtpEngine
from backend.photonic.phaselock import (
    PhaseLockServer,
    build_knock_packet,
    compute_phase_port,
    parse_and_verify_ack,
    send_phase_knock,
)
from backend.photonic.wavelength import WAVELENGTH_LANES, WdmSpectralPolicer

__all__ = [
    'PhotonicMtpEngine',
    'CoherenceGuard',
    'InterfaceCoherence',
    'CoherenceAlert',
    'MtpCouponEngine',
    'StampedCoupon',
    'COUPON_CATALOG',
    'PhaseLockServer',
    'compute_phase_port',
    'build_knock_packet',
    'parse_and_verify_ack',
    'send_phase_knock',
    'WdmSpectralPolicer',
    'WAVELENGTH_LANES',
]
