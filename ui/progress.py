"""
Progress indicators for long-running operations.

A LAN sweep takes seconds and a speed test tens of seconds. Without
feedback the application looks hung, and the natural response is to kill
it half way through.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from typing import Any, TypeVar

from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)

from ui.console import console

T = TypeVar("T")


def build_progress(show_count: bool = True) -> Progress:
    """
    Build a progress bar with the house style.

    Args:
        show_count: Show "23/254" alongside the bar, which is what makes
            a scan's remaining work legible.
    """
    columns: list[Any] = [
        SpinnerColumn(style="accent"),
        TextColumn("[label]{task.description}[/label]"),
        BarColumn(complete_style="accent", finished_style="good"),
        TextColumn("[muted]{task.percentage:>3.0f}%[/muted]"),
    ]

    if show_count:
        columns.append(MofNCompleteColumn())

    columns += [TimeElapsedColumn(), TimeRemainingColumn()]

    return Progress(*columns, console=console, transient=True)


@contextmanager
def spinner(description: str) -> Iterator[None]:
    """
    Show a spinner for an operation of unknown duration.

    Used where no total is available -- a speed test, a DNS probe --
    so a percentage bar would have to invent one.
    """
    progress = Progress(
        SpinnerColumn(style="accent"),
        TextColumn("[label]{task.description}[/label]"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    )

    with progress:
        progress.add_task(description, total=None)

        yield


def track(
    items: Iterable[T],
    description: str = "Working",
    total: int | None = None,
) -> Iterator[T]:
    """
    Iterate a sequence while showing a progress bar.

    Args:
        items: What to iterate.
        description: Label shown beside the bar.
        total: Item count, when ``items`` has no ``len``.
    """
    if total is None:
        try:
            total = len(items)  # type: ignore[arg-type]
        except TypeError:
            total = None

    progress = build_progress(show_count=total is not None)

    with progress:
        task = progress.add_task(description, total=total)

        for item in items:
            yield item

            progress.advance(task)


def run_with_progress(
    work: Callable[..., T],
    description: str,
    *args: Any,
    **kwargs: Any,
) -> T:
    """
    Run a blocking callable while showing a spinner.

    The callable runs on this thread; the spinner animates on Rich's own
    refresh thread, so no extra worker is needed.
    """
    with spinner(description):
        return work(*args, **kwargs)
