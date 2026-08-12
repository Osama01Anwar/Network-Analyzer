"""
Re-export shim.

The OUI database and lookup logic live in
:mod:`plugins.manufacturer_lookup`, which is the spec's name for it.
"""

from __future__ import annotations

from plugins.manufacturer_lookup import (
    SEED_VENDORS,
    ManufacturerLookup,
    lookup_service,
    lookup_vendor,
)

#: Alias matching this module's name.
VendorLookup = ManufacturerLookup

__all__ = [
    "ManufacturerLookup",
    "SEED_VENDORS",
    "VendorLookup",
    "lookup_service",
    "lookup_vendor",
]
