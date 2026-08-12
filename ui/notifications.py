"""
In-terminal notification display.

Renders alerts as transient banners. Desktop toast notifications are a
separate concern and live in :mod:`plugins.notifications`; this module
only draws inside the terminal.
"""

from __future__ import annotations

import threading
from collections import deque
from datetime import datetime
from typing import Any, Deque

from rich.panel import Panel
from rich.text import Text

from core.alert_manager import Alert
from ui.console import console
from ui.formatter import formatter
from utils.constants import SEVERITY_CRITICAL, SEVERITY_INFO, SEVERITY_WARNING


class Notifier:
    """
    Displays and retains recent notifications.

    Thread-safe, because alerts arrive from watcher threads.
    """

    def __init__(self, capacity: int = 20, quiet: bool = False) -> None:
        self._messages: Deque[tuple[datetime, str, str]] = deque(maxlen=capacity)
        self._lock = threading.Lock()

        self.quiet = quiet
        """When set, notifications are retained but not printed."""

    def notify(self, message: str, severity: str = SEVERITY_INFO) -> None:
        """Record a notification and print it unless quiet."""
        with self._lock:
            self._messages.append((datetime.now(), severity, message))

        if self.quiet:
            return

        console.print(
            f"{formatter.timestamp(datetime.now())} " f"{formatter.severity(severity)} {message}"
        )

    def info(self, message: str) -> None:
        """Record an informational notification."""
        self.notify(message, SEVERITY_INFO)

    def warn(self, message: str) -> None:
        """Record a warning notification."""
        self.notify(message, SEVERITY_WARNING)

    def critical(self, message: str) -> None:
        """Record a critical notification."""
        self.notify(message, SEVERITY_CRITICAL)

    def alert(self, alert: Alert) -> None:
        """
        Display an alert as a banner.

        Suitable as an :meth:`~core.alert_manager.AlertManager.subscribe`
        callback, which is how alerts reach the terminal in CLI mode.
        """
        with self._lock:
            self._messages.append((alert.raised_at, alert.severity, alert.message))

        if self.quiet:
            return

        console.print(self.banner(alert))

    @staticmethod
    def banner(alert: Alert) -> Panel:
        """Build a bordered banner for one alert."""
        style = formatter.theme.severity(alert.severity).replace("bold ", "")

        body = Text.from_markup(f"[heading]{alert.title}[/heading]\n[muted]{alert.message}[/muted]")

        return Panel(
            body,
            title=f"[{style}]{alert.severity}[/{style}]",
            border_style=style,
            padding=(0, 1),
        )

    def history(self, limit: int | None = None) -> list[tuple[datetime, str, str]]:
        """Recorded notifications, newest first."""
        with self._lock:
            recorded = list(self._messages)

        recorded.reverse()

        return recorded[:limit] if limit else recorded

    def render(self, limit: int = 5) -> Text:
        """Render recent notifications as text, for embedding in a panel."""
        body = Text()

        for index, (moment, severity, message) in enumerate(self.history(limit)):
            if index:
                body.append("\n")

            body.append_text(
                Text.from_markup(
                    f"{formatter.timestamp(moment)} " f"{formatter.severity(severity)} {message}"
                )
            )

        return body

    def clear(self) -> None:
        """Discard recorded notifications."""
        with self._lock:
            self._messages.clear()

    def attach(self, manager: Any) -> None:
        """Subscribe this notifier to an alert manager."""
        manager.subscribe(self.alert)

    def detach(self, manager: Any) -> None:
        """Unsubscribe from an alert manager."""
        manager.unsubscribe(self.alert)

    def __len__(self) -> int:
        with self._lock:
            return len(self._messages)


#: Shared notifier.
notifier = Notifier()
