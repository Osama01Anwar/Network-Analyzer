"""
Desktop toast notifications.

Delivers alerts outside the terminal, which is the point of running a
monitor in the background. In-terminal banners live in
:mod:`ui.notifications`.

Uses PowerShell's built-in toast support rather than a third-party
notification library: it needs no extra dependency, works on Windows 10
and 11, and degrades to a no-op elsewhere.
"""

from __future__ import annotations

import threading
from typing import Any, Final

from core.logger import Logger
from utils.constants import APP_NAME, SEVERITY_CRITICAL, SEVERITY_WARNING
from utils.helpers import run_command
from utils.permissions import is_windows
from utils.timers import RateLimiter

logger = Logger.get(__name__)

#: PowerShell that raises a Windows toast via the WinRT API.
#: The text is injected as a single-quoted PowerShell literal, so any
#: embedded quote must be doubled -- see :func:`_escape`.
_TOAST_SCRIPT: Final = """
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] > $null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType=WindowsRuntime] > $null
$template = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent(
    [Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$texts = $template.GetElementsByTagName('text')
$texts.Item(0).AppendChild($template.CreateTextNode('{title}')) > $null
$texts.Item(1).AppendChild($template.CreateTextNode('{message}')) > $null
$toast = [Windows.UI.Notifications.ToastNotification]::new($template)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{app}').Show($toast)
"""

#: Toasts per minute. Windows itself collapses a flood into the Action
#: Centre, but a flapping adapter would still produce dozens of pops.
MAX_PER_MINUTE: Final = 6


def _escape(text: str) -> str:
    """
    Make text safe inside a single-quoted PowerShell string.

    Doubling the quote is PowerShell's own escape; without it a device
    name containing an apostrophe -- "Adnan's iPhone", which is on this
    very machine's profile list -- would terminate the string early and
    turn the rest into executable code.
    """
    return text.replace("'", "''").replace("\r", " ").replace("\n", " ")


class DesktopNotifier:
    """
    Sends Windows toast notifications.

    Args:
        enabled: Turn notifications off without removing the subscriber.
        app_name: Name shown as the toast's source.
    """

    def __init__(self, enabled: bool = True, app_name: str = APP_NAME) -> None:
        self.enabled = enabled and is_windows()
        self.app_name = app_name

        self._limiter = RateLimiter(limit=MAX_PER_MINUTE, period=60.0)
        self._sent = 0
        self._suppressed = 0
        self._lock = threading.Lock()

    def available(self) -> bool:
        """Whether desktop notifications can be delivered."""
        return self.enabled

    def send(self, title: str, message: str, force: bool = False) -> bool:
        """
        Send a toast notification.

        Args:
            title: Toast heading.
            message: Body text.
            force: Bypass the rate limit, for genuinely critical alerts.

        Returns:
            ``True`` if the toast was dispatched. Never raises: a failed
            notification must not disturb the monitoring that produced it.
        """
        if not self.enabled:
            return False

        if not force and not self._limiter.allow():
            with self._lock:
                self._suppressed += 1

            logger.debug("Suppressed toast %r (rate limited)", title)

            return False

        script = _TOAST_SCRIPT.format(
            title=_escape(title),
            message=_escape(message),
            app=_escape(self.app_name),
        )

        returncode, _, stderr = run_command(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
            timeout=10,
        )

        if returncode != 0:
            logger.debug("Toast notification failed: %s", stderr.strip()[:200])

            return False

        with self._lock:
            self._sent += 1

        return True

    def alert(self, alert: Any) -> None:
        """
        Send a toast for an alert.

        Suitable as an :meth:`~core.alert_manager.AlertManager.subscribe`
        callback. Only warnings and above are delivered -- an
        informational IP change does not warrant interrupting the user.
        """
        if alert.severity not in {SEVERITY_WARNING, SEVERITY_CRITICAL}:
            return

        self.send(
            f"{APP_NAME}: {alert.title}",
            alert.message,
            force=alert.severity == SEVERITY_CRITICAL,
        )

    def attach(self, manager: Any) -> None:
        """Subscribe this notifier to an alert manager."""
        manager.subscribe(self.alert)

    def detach(self, manager: Any) -> None:
        """Unsubscribe from an alert manager."""
        manager.unsubscribe(self.alert)

    def statistics(self) -> dict[str, Any]:
        """Counts of delivered and suppressed notifications."""
        with self._lock:
            return {
                "enabled": self.enabled,
                "sent": self._sent,
                "suppressed": self._suppressed,
                "remaining_this_minute": self._limiter.remaining,
            }


#: Shared notifier, honouring the configured setting.
def _build() -> DesktopNotifier:
    """Build the shared notifier from configuration."""
    try:
        from config import config

        enabled = config.settings.alerts.desktop_notifications
    except Exception:
        enabled = True

    return DesktopNotifier(enabled=enabled)


desktop_notifier = _build()


def notify(title: str, message: str) -> bool:
    """Send a desktop notification using the shared notifier."""
    return desktop_notifier.send(title, message)
