"""
Value formatting for display.

Wraps the unit conversions in :mod:`utils.converters` with the styling
rules in :mod:`ui.theme`, so a figure arrives at the screen both
correctly formatted and correctly coloured.

Every formatter renders ``None`` as a muted dash rather than as "0" or
"None". "Not measured" and "measured as zero" mean different things --
zero packet loss is good news, unmeasured packet loss is not news at all.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from ui.theme import Theme_
from ui.theme import theme as default_theme
from utils.converters import (
    bits_to_human,
    bytes_to_human,
    ms_to_human,
    seconds_to_human,
)

#: Rendered in place of any value that could not be measured.
UNKNOWN = "-"


class Formatter:
    """Formats values as styled Rich markup."""

    def __init__(self, theme: Theme_ | None = None) -> None:
        self.theme = default_theme if theme is None else theme

    # -- primitives --------------------------------------------------------

    def unknown(self) -> str:
        """The muted placeholder for an unmeasured value."""
        return self.theme.style(UNKNOWN, self.theme.palette.muted)

    def text(self, value: Any, style: str = "") -> str:
        """Render any value, falling back to the placeholder if empty."""
        if value is None or value == "":
            return self.unknown()

        return self.theme.style(str(value), style) if style else str(value)

    def label(self, text: str) -> str:
        """Render a field label."""
        return self.theme.style(text, self.theme.palette.muted)

    def heading(self, text: str) -> str:
        """Render a section heading."""
        return self.theme.style(text, self.theme.palette.heading)

    # -- booleans ----------------------------------------------------------

    def boolean(
        self,
        value: bool | None,
        yes: str = "Yes",
        no: str = "No",
        invert: bool = False,
    ) -> str:
        """Render a boolean, coloured by whether it is the good outcome."""
        if value is None:
            return self.unknown()

        return self.theme.style(yes if value else no, self.theme.boolean(value, invert))

    def status(self, value: bool | None, yes: str = "Online", no: str = "Offline") -> str:
        """Render a connectivity status."""
        return self.boolean(value, yes, no)

    # -- measurements ------------------------------------------------------

    def percent(self, value: float | None, higher_is_worse: bool = True) -> str:
        """Render a percentage, coloured against the standard thresholds."""
        if value is None:
            return self.unknown()

        style = (
            self.theme.percentage(value)
            if higher_is_worse
            else self.theme.scale(value, warn=40, bad=20, higher_is_worse=False)
        )

        return self.theme.style(f"{value:.0f}%", style)

    def latency(self, milliseconds: float | None) -> str:
        """Render a latency figure, coloured by severity."""
        if milliseconds is None:
            return self.unknown()

        return self.theme.style(ms_to_human(milliseconds), self.theme.latency(milliseconds))

    def loss(self, percent: float | None) -> str:
        """Render a packet-loss percentage, coloured by severity."""
        if percent is None:
            return self.unknown()

        return self.theme.style(f"{percent:.1f}%", self.theme.loss(percent))

    def rate(self, bits_per_second: float | None, style: str = "") -> str:
        """Render a throughput figure."""
        if bits_per_second is None:
            return self.unknown()

        return self.theme.style(
            bits_to_human(bits_per_second),
            style or self.theme.palette.accent,
        )

    def size(self, byte_count: int | None) -> str:
        """Render a byte total."""
        if byte_count is None:
            return self.unknown()

        return bytes_to_human(byte_count)

    def duration(self, seconds: float | None) -> str:
        """Render a duration."""
        if seconds is None:
            return self.unknown()

        return seconds_to_human(seconds)

    def speed(self, mbps: float | None) -> str:
        """Render a link speed in Mbps."""
        if mbps is None:
            return self.unknown()

        return f"{mbps:,} Mbps"

    def signal(self, quality: int | None, rssi: int | None = None) -> str:
        """
        Render a Wi-Fi signal.

        Shows the percentage with the dBm estimate alongside, since
        percentage alone hides how close a link is to dropping.
        """
        if quality is None:
            return self.unknown()

        style = self.theme.signal(quality)
        text = f"{quality}%"

        if rssi is not None:
            text = f"{quality}% ({rssi} dBm)"

        return self.theme.style(text, style)

    # -- composites --------------------------------------------------------

    def bar(self, value: float | None, width: int = 20, maximum: float = 100.0) -> str:
        """Render a horizontal bar."""
        return self.theme.bar(value, width=width, maximum=maximum)

    def metric(self, value: float | None, width: int = 8, suffix: str = "%") -> str:
        """
        Render a bar and its numeric value together.

        The bar is deliberately narrow. A dashboard column is roughly 24
        characters on an 80-column terminal, and a wider bar pushes the
        number onto a second line, which costs a row per metric and makes
        the panel unreadable.
        """
        if value is None:
            return f"{self.theme.bar(None, width)} {self.unknown()}"

        return f"{self.theme.bar(value, width)} {value:>5.1f}{suffix}"

    def severity(self, level: str) -> str:
        """Render an alert severity name."""
        return self.theme.style(level, self.theme.severity(level))

    def timestamp(self, moment: datetime | None, fmt: str = "%H:%M:%S") -> str:
        """Render a timestamp."""
        if moment is None:
            return self.unknown()

        return self.theme.style(moment.strftime(fmt), self.theme.palette.muted)

    def truncate(self, text: str, width: int) -> str:
        """Shorten text to fit a column, with an ellipsis."""
        if len(text) <= width:
            return text

        return text[: max(0, width - 1)] + "…"

    def trend(self, direction: str) -> str:
        """
        Render a trend as an arrow.

        Colour is deliberately not applied: whether "increasing" is good
        or bad depends on the metric, and this formatter does not know
        which metric it is being called for.
        """
        arrows = {
            "Increasing": "↑",
            "Improving": "↑",
            "Decreasing": "↓",
            "Weakening": "↓",
            "Stable": "→",
        }

        arrow = arrows.get(direction, "")

        return f"{arrow} {direction}" if arrow else direction


#: Shared formatter, matching the shared theme.
formatter = Formatter()
