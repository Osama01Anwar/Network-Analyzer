"""
Re-export shim.

VPN detection lives in :mod:`core.vpn_detector`, alongside the adapter
classification it depends on.
"""

from __future__ import annotations

from core.vpn_detector import VPN_MARKERS, VPNDetector, VPNStatus

__all__ = ["VPNDetector", "VPNStatus", "VPN_MARKERS"]
