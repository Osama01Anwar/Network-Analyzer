"""
Terminal charts.

Sparklines and bar charts drawn with Unicode block characters. These are
text, not images: they render inside a Rich table cell, cost nothing, and
work over SSH -- which matters for a tool people run on a machine whose
network is misbehaving.

matplotlib is used only for the image charts embedded in exported HTML
and PDF reports, never for the live dashboard.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Final

from ui.theme import Theme_
from ui.theme import theme as default_theme

#: Eight levels of vertical fill, for sparklines.
BLOCKS: Final = "▁▂▃▄▅▆▇█"

#: Horizontal fill, in eighths, for sub-character bar precision.
PARTIALS: Final = " ▏▎▍▌▋▊▉█"


def sparkline(
    values: Sequence[float],
    width: int = 30,
    minimum: float | None = None,
    maximum: float | None = None,
) -> str:
    """
    Render a series as a single-line sparkline.

    Args:
        values: The series, oldest first.
        width: Maximum characters. A longer series is downsampled.
        minimum: Lower bound. Defaults to the series minimum.
        maximum: Upper bound. Defaults to the series maximum.

    Returns:
        A string of block characters, or an empty string for an empty
        series.
    """
    if not values:
        return ""

    samples = _downsample(values, width)

    low = min(samples) if minimum is None else minimum
    high = max(samples) if maximum is None else maximum

    span = high - low

    # A flat series has no range to scale against. Drawing it at the
    # bottom of the chart would imply zero; the midpoint is honest.
    if span <= 0:
        return BLOCKS[len(BLOCKS) // 2] * len(samples)

    out = []

    for value in samples:
        fraction = (value - low) / span
        index = int(round(fraction * (len(BLOCKS) - 1)))
        out.append(BLOCKS[max(0, min(len(BLOCKS) - 1, index))])

    return "".join(out)


def _downsample(values: Sequence[float], width: int) -> list[float]:
    """
    Reduce a series to at most ``width`` points by averaging buckets.

    Averaging rather than taking every Nth sample, so a brief spike
    still shows rather than being skipped over entirely.
    """
    if width < 1:
        return []

    if len(values) <= width:
        return list(values)

    bucket = len(values) / width
    out: list[float] = []

    for index in range(width):
        start = int(index * bucket)
        end = max(start + 1, int((index + 1) * bucket))
        chunk = values[start:end]

        out.append(sum(chunk) / len(chunk))

    return out


def bar(
    value: float,
    maximum: float,
    width: int = 20,
    style: str = "",
    theme: Theme_ | None = None,
) -> str:
    """
    Render a horizontal bar with sub-character precision.

    Args:
        value: The measurement.
        maximum: The value corresponding to a full bar.
        width: Bar width in characters.
        style: Rich style for the filled portion.
        theme: Theme for the default colour and the empty track.
    """
    active = default_theme if theme is None else theme

    if maximum <= 0:
        return active.style("░" * width, active.palette.muted)

    fraction = max(0.0, min(1.0, value / maximum))
    exact = fraction * width

    full = int(exact)
    remainder = int((exact - full) * (len(PARTIALS) - 1))

    filled = "█" * full + (PARTIALS[remainder] if remainder and full < width else "")
    empty = "░" * (width - len(filled))

    colour = style or active.percentage(fraction * 100)

    return active.style(filled, colour) + active.style(empty, active.palette.muted)


def bar_chart(
    data: dict[str, float],
    width: int = 30,
    limit: int = 10,
    theme: Theme_ | None = None,
) -> str:
    """
    Render a labelled horizontal bar chart.

    Bars are scaled against the largest value rather than an absolute
    maximum, so the shape of the distribution is visible regardless of
    magnitude.

    Args:
        data: Label to value.
        width: Bar width in characters.
        limit: Maximum bars to draw, largest first.
        theme: Theme for colours.
    """
    if not data:
        return ""

    active = default_theme if theme is None else theme

    ordered = sorted(data.items(), key=lambda item: item[1], reverse=True)[:limit]
    largest = max(value for _, value in ordered) or 1.0

    label_width = max(len(label) for label, _ in ordered)

    lines = []

    for label, value in ordered:
        drawn = bar(value, largest, width, theme=active)
        lines.append(f"{label:<{label_width}}  {drawn}  {value:g}")

    return "\n".join(lines)


def histogram(
    values: Sequence[float],
    buckets: int = 10,
    width: int = 30,
    theme: Theme_ | None = None,
) -> str:
    """
    Render a distribution as a bucketed bar chart.

    Useful for latency samples, where the *shape* matters more than the
    mean: a bimodal distribution indicates intermittent congestion that
    an average would hide entirely.
    """
    if not values or buckets < 1:
        return ""

    low = min(values)
    high = max(values)
    span = high - low

    if span <= 0:
        return f"all {len(values)} samples at {low:g}"

    counts = [0] * buckets

    for value in values:
        index = int((value - low) / span * buckets)
        counts[min(index, buckets - 1)] += 1

    data = {}

    for index, count in enumerate(counts):
        start = low + (span / buckets) * index
        end = start + span / buckets
        data[f"{start:6.1f}-{end:6.1f}"] = count

    # Preserve bucket order rather than sorting by size: a histogram
    # sorted by frequency is no longer a histogram.
    active = default_theme if theme is None else theme
    largest = max(counts) or 1
    label_width = max(len(label) for label in data)

    return "\n".join(
        f"{label:<{label_width}}  {bar(count, largest, width, theme=active)}  {count}"
        for label, count in data.items()
    )


def dual_sparkline(
    upload: Sequence[float],
    download: Sequence[float],
    width: int = 30,
    theme: Theme_ | None = None,
) -> str:
    """
    Render upload and download sparklines on a shared scale.

    A shared scale is the point: drawn independently, a 1 Mbps upload and
    a 100 Mbps download would look identical, which is actively
    misleading.
    """
    active = default_theme if theme is None else theme

    combined = list(upload) + list(download)

    if not combined:
        return ""

    high = max(combined)

    up = sparkline(upload, width, minimum=0, maximum=high)
    down = sparkline(download, width, minimum=0, maximum=high)

    return (
        f"{active.style('up  ', active.palette.muted)}"
        f"{active.style(up, active.palette.warn)}\n"
        f"{active.style('down', active.palette.muted)}"
        f"{active.style(down, active.palette.info)}"
    )
