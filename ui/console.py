"""
The shared Rich console.

A single console instance is used across the whole UI. Rich serialises
writes through the console it owns, so two consoles writing concurrently
-- the dashboard's live region and a background watcher's log line --
would interleave mid-line and corrupt the display.
"""

from __future__ import annotations

from typing import Any

from rich.console import Console

from config import config
from ui.theme import Theme_, get_theme


def build_console(theme_name: str | None = None, **kwargs: Any) -> Console:
    """
    Build a console using the configured theme.

    Args:
        theme_name: Palette name. Defaults to the configured theme.
        **kwargs: Passed through to :class:`rich.console.Console`.
    """
    name = theme_name or config.settings.application.theme

    return Console(theme=get_theme(name).rich_theme(), **kwargs)


#: The console every UI component writes through.
console: Console = build_console()

#: The active theme, matching :data:`console`.
active_theme: Theme_ = get_theme(config.settings.application.theme)


def set_theme(name: str) -> None:
    """
    Switch the palette at runtime.

    Rebuilds the shared console in place so existing references keep
    working -- panels and the dashboard capture ``console`` at import
    time, and replacing the module global would leave them pointing at
    the old one.
    """
    global active_theme

    active_theme = get_theme(name)
    console.push_theme(active_theme.rich_theme())


def print_error(message: str, hint: str = "") -> None:
    """
    Print an error, with an optional actionable hint.

    Errors go to stderr so that piping the application's normal output
    to a file does not swallow them.
    """
    console.print(f"[bad]Error:[/bad] {message}", style="")

    if hint:
        console.print(f"[muted]{hint}[/muted]")


def print_warning(message: str) -> None:
    """Print a warning."""
    console.print(f"[warn]Warning:[/warn] {message}")


def print_success(message: str) -> None:
    """Print a success message."""
    console.print(f"[good]{message}[/good]")


def print_info(message: str) -> None:
    """Print an informational message."""
    console.print(f"[info]{message}[/info]")


def rule(title: str = "") -> None:
    """Print a horizontal rule with an optional title."""
    console.rule(f"[heading]{title}[/heading]" if title else "")


def clear() -> None:
    """Clear the terminal."""
    console.clear()
