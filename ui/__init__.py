"""
Terminal user interface.

Built on Rich. Everything writes through the single shared console in
:mod:`ui.console` -- Rich serialises writes per console, so two consoles
rendering concurrently would interleave mid-line and corrupt the display.

Layout of the package::

    theme / colors      colour palettes and value-to-style rules
    formatter           value formatting, with "not measured" handling
    tables / panels     Rich builders for the domain objects
    charts              sparklines and bar charts drawn in text
    widgets             aggregate re-export of the above
    dashboard           the live auto-refreshing view
    menu                interactive front end
    console / splash    shared console, startup banner
    progress            spinners and progress bars
    notifications       in-terminal alert banners
"""

from __future__ import annotations

# NOTE: the `console` *object* is deliberately not re-exported here.
# `from ui.console import console` in this file would rebind the
# attribute ``ui.console`` from the submodule to the Console instance,
# so `import ui.console` would then yield a Console rather than a
# module. Import it explicitly instead:
#
#     from ui.console import console
from ui.console import (
    print_error,
    print_info,
    print_success,
    print_warning,
    rule,
    set_theme,
)
from ui.dashboard import Dashboard, run_dashboard
from ui.formatter import Formatter, formatter
from ui.menu import Menu, MenuItem, build_main_menu
from ui.notifications import Notifier, notifier
from ui.panels import Panels, panels
from ui.progress import build_progress, spinner, track
from ui.tables import Tables, tables
from ui.theme import Palette, Theme_, get_theme, theme

__all__ = [
    "Dashboard",
    "Formatter",
    "Menu",
    "MenuItem",
    "Notifier",
    "Palette",
    "Panels",
    "Tables",
    "Theme_",
    "build_main_menu",
    "build_progress",
    "formatter",
    "get_theme",
    "notifier",
    "panels",
    "print_error",
    "print_info",
    "print_success",
    "print_warning",
    "rule",
    "run_dashboard",
    "set_theme",
    "spinner",
    "tables",
    "theme",
    "track",
]
