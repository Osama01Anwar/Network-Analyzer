"""
Startup banner and environment summary.

Shown once at launch. Its real job is not decoration: it reports which
privilege-gated features are unavailable *before* the user tries to use
them, so a missing Npcap or a disabled Location Services is discovered
up front rather than as a silently empty result later.
"""

from __future__ import annotations

from pathlib import Path

from rich.align import Align
from rich.console import Group
from rich.panel import Panel
from rich.text import Text

from config import BASE_DIR
from ui.console import console
from ui.formatter import formatter
from utils.constants import APP_DESCRIPTION, APP_NAME, APP_VERSION

#: Fallback banner, used when assets/logo.txt is missing or empty.
DEFAULT_LOGO = r"""
 _  _     _                      _      _                _
| \| |___| |___ __ _____ _ _ _ _| |__  /_\  _ _  __ _ | |_  _ ___ ___ _ _
| .` / -_)  _\ V  V / _ \ '_| / /  _ \/ _ \| ' \/ _` || | || |_ / -_) '_|
|_|\_\___|\__|\_/\_/\___/_| |_\_\___/_/ \_\_||_\__,_||_|\_, /__\___|_|
                                                        |__/
"""


def load_logo(path: Path | None = None) -> str:
    """
    Load the ASCII logo, falling back to the built-in one.

    Args:
        path: Logo file. Defaults to ``assets/logo.txt``.
    """
    target = path or BASE_DIR / "assets" / "logo.txt"

    try:
        if target.exists():
            text = target.read_text(encoding="utf-8").rstrip()

            if text.strip():
                return text
    except OSError:
        pass

    return DEFAULT_LOGO.rstrip("\n")


def banner(compact: bool = False) -> Panel:
    """
    Build the startup banner.

    Args:
        compact: Omit the ASCII art, for narrow terminals and for output
            that will be piped somewhere.
    """
    title = Text.from_markup(
        f"[heading]{APP_NAME}[/heading] [muted]v{APP_VERSION}[/muted]\n"
        f"[muted]{APP_DESCRIPTION}[/muted]"
    )

    if compact:
        return Panel(Align.center(title), border_style="border", padding=(0, 2))

    art = Text(load_logo(), style="accent", no_wrap=True, overflow="crop")

    return Panel(
        Align.center(Group(art, Text(""), title)),
        border_style="border",
        padding=(0, 2),
    )


def environment() -> Panel:
    """
    Build a panel describing the runtime environment.

    Lists each privilege-gated capability with the reason it is
    unavailable, so the reason is visible before it matters.
    """
    from utils.permissions import capabilities

    body = Text()

    for index, capability in enumerate(capabilities()):
        if index:
            body.append("\n")

        state = formatter.boolean(capability.available, "available", "unavailable")

        line = f"[label]{capability.name:<26}[/label] {state}"

        if not capability.available and capability.reason:
            line += f"  [muted]{capability.reason}[/muted]"

        body.append_text(Text.from_markup(line))

    return Panel(
        body,
        title="[heading]Environment[/heading]",
        border_style="border",
        padding=(0, 1),
    )


def show(compact: bool = False, show_environment: bool = True) -> None:
    """
    Print the startup banner and, optionally, the environment summary.

    Args:
        compact: Use the compact banner.
        show_environment: Also print capability availability.
    """
    console.print(banner(compact))

    if show_environment:
        console.print(environment())
