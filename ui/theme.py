"""
Visual theme: colours, styles and severity mapping.

One place decides what "good", "degraded" and "bad" look like, so a
signal strength, a latency figure and an alert severity are coloured on
the same scale everywhere they appear. Without this, each panel invents
its own thresholds and the dashboard stops being readable at a glance.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Final

from rich.theme import Theme

from utils.constants import SEVERITY_CRITICAL, SEVERITY_INFO, SEVERITY_WARNING


@dataclass(frozen=True, slots=True)
class Palette:
    """A named set of colours."""

    name: str = "dark"

    good: str = "green"
    warn: str = "yellow"
    bad: str = "red"
    info: str = "cyan"
    muted: str = "bright_black"
    accent: str = "bright_cyan"
    heading: str = "bold bright_white"
    border: str = "cyan"
    background: str = ""

    #: Colours used in order for multi-series charts and grouped bars.
    series: tuple[str, ...] = field(
        default_factory=lambda: (
            "cyan",
            "magenta",
            "green",
            "yellow",
            "blue",
            "bright_red",
        )
    )


DARK: Final = Palette(name="dark")

LIGHT: Final = Palette(
    name="light",
    good="dark_green",
    warn="dark_orange3",
    bad="red3",
    info="blue",
    muted="grey42",
    accent="blue",
    heading="bold black",
    border="blue",
)

#: A palette that uses no colour at all, for terminals that cannot
#: render it and for piping output to a file.
MONOCHROME: Final = Palette(
    name="mono",
    good="default",
    warn="default",
    bad="bold",
    info="default",
    muted="dim",
    accent="bold",
    heading="bold",
    border="default",
    series=("default",) * 6,
)

PALETTES: Final[dict[str, Palette]] = {
    "dark": DARK,
    "light": LIGHT,
    "mono": MONOCHROME,
}


class Theme_:
    """
    Maps values to styles.

    Named with a trailing underscore so it cannot shadow
    :class:`rich.theme.Theme`, which this module also uses.
    """

    def __init__(self, palette: Palette | None = None) -> None:
        self.palette = palette or DARK

    # -- rich integration --------------------------------------------------

    def rich_theme(self) -> Theme:
        """Build the :class:`rich.theme.Theme` for a console."""
        colours = self.palette

        return Theme(
            {
                "good": colours.good,
                "warn": colours.warn,
                "bad": colours.bad,
                "info": colours.info,
                "muted": colours.muted,
                "accent": colours.accent,
                "heading": colours.heading,
                "border": colours.border,
                "metric": colours.accent,
                "label": colours.muted,
                "critical": f"bold {colours.bad}",
                "warning": colours.warn,
            }
        )

    # -- severity ----------------------------------------------------------

    def severity(self, level: str) -> str:
        """Style for an alert severity name."""
        return {
            SEVERITY_INFO: self.palette.info,
            SEVERITY_WARNING: self.palette.warn,
            SEVERITY_CRITICAL: f"bold {self.palette.bad}",
        }.get(level, self.palette.muted)

    def boolean(self, value: bool | None, invert: bool = False) -> str:
        """
        Style for a yes/no value.

        Args:
            value: The value. ``None`` is styled as unknown, not as bad,
                because "not measured" is different from "failing".
            invert: Treat ``True`` as the bad outcome, for values such as
                "packet loss detected".
        """
        if value is None:
            return self.palette.muted

        good = not value if invert else value

        return self.palette.good if good else self.palette.bad

    # -- thresholds --------------------------------------------------------

    def scale(
        self,
        value: float | None,
        warn: float,
        bad: float,
        higher_is_worse: bool = True,
    ) -> str:
        """
        Style a numeric value against two thresholds.

        Args:
            value: The measurement. ``None`` styles as muted.
            warn: Boundary at which the value becomes concerning.
            bad: Boundary at which it becomes a problem.
            higher_is_worse: ``True`` for CPU or latency, ``False`` for
                signal strength or throughput.
        """
        if value is None:
            return self.palette.muted

        if higher_is_worse:
            if value >= bad:
                return self.palette.bad

            if value >= warn:
                return self.palette.warn
        else:
            if value <= bad:
                return self.palette.bad

            if value <= warn:
                return self.palette.warn

        return self.palette.good

    def percentage(self, value: float | None) -> str:
        """Style a utilisation percentage where high is bad."""
        return self.scale(value, warn=75, bad=90)

    def signal(self, quality: float | None) -> str:
        """Style a Wi-Fi quality percentage where low is bad."""
        return self.scale(quality, warn=40, bad=20, higher_is_worse=False)

    def latency(self, milliseconds: float | None) -> str:
        """Style a latency figure where high is bad."""
        return self.scale(milliseconds, warn=100, bad=250)

    def loss(self, percent: float | None) -> str:
        """Style a packet-loss percentage where high is bad."""
        return self.scale(percent, warn=2, bad=10)

    # -- helpers -----------------------------------------------------------

    def style(self, text: str, style: str) -> str:
        """Wrap text in rich markup."""
        return f"[{style}]{text}[/{style}]"

    def status(self, ok: bool | None, yes: str = "OK", no: str = "FAIL") -> str:
        """Render a boolean as coloured status text."""
        if ok is None:
            return self.style("unknown", self.palette.muted)

        return self.style(yes if ok else no, self.boolean(ok))

    def bar(
        self,
        value: float | None,
        width: int = 20,
        maximum: float = 100.0,
        style: str | None = None,
    ) -> str:
        """
        Render a horizontal bar using block characters.

        Args:
            value: The measurement, clamped into ``0..maximum``.
            width: Bar width in characters.
            maximum: The value corresponding to a full bar.
            style: Style override. Defaults to the threshold colour.

        Returns:
            Rich markup for the bar. An unmeasured value renders as an
            empty track rather than a zero-length bar, so "no data" is
            visually distinct from "zero".
        """
        if value is None:
            return self.style("-" * width, self.palette.muted)

        fraction = max(0.0, min(1.0, value / maximum if maximum else 0.0))
        filled = int(round(fraction * width))

        colour = style or self.percentage(value / maximum * 100 if maximum else 0)

        return self.style("█" * filled, colour) + self.style(
            "░" * (width - filled), self.palette.muted
        )


def get_theme(name: str = "dark") -> Theme_:
    """
    Build a theme by palette name.

    Falls back to the dark palette for an unknown name rather than
    raising: a bad theme setting should not stop the application.
    """
    return Theme_(PALETTES.get(name.casefold(), DARK))


#: Shared theme, configured from ``config/settings.json`` at startup.
theme = get_theme()
