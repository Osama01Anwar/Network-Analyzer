"""
Re-export shim.

Colour definitions live in :mod:`ui.theme` alongside the logic that maps
values to them, so that a colour and the rule for when to use it cannot
drift apart.
"""

from __future__ import annotations

from ui.theme import (
    DARK,
    LIGHT,
    MONOCHROME,
    PALETTES,
    Palette,
    Theme_,
    get_theme,
    theme,
)

__all__ = [
    "DARK",
    "LIGHT",
    "MONOCHROME",
    "PALETTES",
    "Palette",
    "Theme_",
    "get_theme",
    "theme",
]
