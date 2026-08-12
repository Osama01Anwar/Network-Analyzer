"""
Re-export shim.

Firewall inspection lives in :mod:`core.firewall_status`.
"""

from __future__ import annotations

from core.firewall_status import PROFILES, FirewallProfile, FirewallStatus

__all__ = ["FirewallStatus", "FirewallProfile", "PROFILES"]
