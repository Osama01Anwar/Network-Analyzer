"""
Reusable display widgets.

The aggregate entry point for the UI layer: panels, tables and charts are
implemented in their own focused modules and re-exported here under the
single name the project structure uses.

    from ui.widgets import panels, tables, sparkline
"""

from __future__ import annotations

from ui.charts import bar, bar_chart, dual_sparkline, histogram, sparkline
from ui.formatter import Formatter, formatter
from ui.panels import Panels, panels
from ui.tables import Tables, tables
from ui.theme import Palette, Theme_, get_theme, theme

__all__ = [
    "Formatter",
    "Palette",
    "Panels",
    "Tables",
    "Theme_",
    "bar",
    "bar_chart",
    "dual_sparkline",
    "formatter",
    "get_theme",
    "histogram",
    "panels",
    "sparkline",
    "tables",
    "theme",
]
