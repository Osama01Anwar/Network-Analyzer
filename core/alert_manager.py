"""
Alert generation, deduplication and history.

Sits between the monitoring layer and the user. Listeners and the monitor
publish raw observations to the event bus; this module decides which of
them a person actually needs to see, applying the limits in
``config/thresholds.json``.

Two behaviours matter more than the threshold arithmetic:

**Cooldown.** A flapping adapter or a link hovering at 89% CPU would
otherwise emit an alert every polling interval. Each alert key is rate
limited, so a persistent condition is reported once and then stays quiet.

**Resolution.** An alert that fires is also expected to clear. A
condition that returns to normal emits a matching ``resolved`` event, so
the dashboard can stop showing a warning that no longer applies rather
than accumulating stale red text.
"""

from __future__ import annotations

import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Deque, Final

from config import Threshold, config
from core.event_bus import EventBus, event_bus
from core.logger import Logger
from models.event import Event
from utils.constants import SEVERITY_CRITICAL, SEVERITY_INFO, SEVERITY_WARNING
from utils.converters import bits_to_human
from utils.timers import RateLimiter

logger = Logger.get(__name__)

#: Event published when an alert is raised or cleared.
ALERT_RAISED: Final = "alert.raised"
ALERT_RESOLVED: Final = "alert.resolved"

#: Severity ordering, used for sorting and filtering.
SEVERITY_ORDER: Final[dict[str, int]] = {
    SEVERITY_INFO: 0,
    SEVERITY_WARNING: 1,
    SEVERITY_CRITICAL: 2,
}


@dataclass(slots=True)
class Alert:
    """A single condition worth telling the user about."""

    key: str
    """Stable identity, e.g. ``"cpu_percent"`` or ``"adapter.Wi-Fi"``.

    Deduplication, cooldown and resolution all key off this, so it must
    describe the *condition*, not the moment it occurred.
    """

    title: str
    message: str
    severity: str = SEVERITY_WARNING
    category: str = "system"
    value: float | None = None
    threshold: float | None = None
    raised_at: datetime = field(default_factory=datetime.now)
    resolved_at: datetime | None = None
    count: int = 1
    """How many times this condition has recurred while active."""

    context: dict[str, Any] = field(default_factory=dict)

    @property
    def active(self) -> bool:
        """Whether the condition is still current."""
        return self.resolved_at is None

    @property
    def rank(self) -> int:
        """Numeric severity, for sorting."""
        return SEVERITY_ORDER.get(self.severity, 0)

    @property
    def duration_seconds(self) -> float:
        """How long the condition has been, or was, active."""
        end = self.resolved_at or datetime.now()

        return (end - self.raised_at).total_seconds()

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-serialisable representation."""
        return {
            "key": self.key,
            "title": self.title,
            "message": self.message,
            "severity": self.severity,
            "category": self.category,
            "value": self.value,
            "threshold": self.threshold,
            "raised_at": self.raised_at.isoformat(),
            "resolved_at": self.resolved_at.isoformat() if self.resolved_at else None,
            "duration_seconds": round(self.duration_seconds, 1),
            "active": self.active,
            "count": self.count,
            "context": self.context,
        }

    def to_event(self) -> Event:
        """Convert to an :class:`~models.event.Event` for the event bus."""
        return Event(
            name=ALERT_RAISED if self.active else ALERT_RESOLVED,
            message=self.message,
            source=self.category,
            severity=self.severity,
            data=self.as_dict(),
        )

    def __str__(self) -> str:
        marker = "" if self.active else " (resolved)"

        return f"[{self.severity}] {self.title}: {self.message}{marker}"


class AlertManager:
    """
    Raises, deduplicates and resolves alerts.

    Thread-safe: listeners run on their own threads and all publish here.

    Args:
        bus: Event bus to publish on. Defaults to the shared instance.
        cooldown: Seconds before the same alert key may fire again.
        history_size: Maximum resolved alerts to retain.
    """

    def __init__(
        self,
        bus: EventBus | None = None,
        cooldown: float | None = None,
        history_size: int | None = None,
    ) -> None:
        settings = config.settings.alerts

        self._bus = event_bus if bus is None else bus
        self._cooldown = cooldown if cooldown is not None else settings.cooldown_seconds
        self._enabled = settings.enabled

        self._active: dict[str, Alert] = {}
        self._history: Deque[Alert] = deque(
            maxlen=history_size or settings.max_history,
        )

        self._limiters: dict[str, RateLimiter] = {}
        self._subscribers: list[Callable[[Alert], None]] = []
        self._lock = threading.RLock()

        self._thresholds = config.thresholds

    # -- configuration ----------------------------------------------------

    @property
    def enabled(self) -> bool:
        """Whether alerting is switched on."""
        return self._enabled

    def enable(self) -> None:
        """Switch alerting on."""
        self._enabled = True

    def disable(self) -> None:
        """Switch alerting off without discarding history."""
        self._enabled = False

    def reload_thresholds(self) -> None:
        """Re-read ``config/thresholds.json``."""
        config.reload()
        self._thresholds = config.thresholds

    def subscribe(self, callback: Callable[[Alert], None]) -> None:
        """
        Register a callback invoked for every raised alert.

        Used by the desktop-notification plugin and the dashboard.
        """
        with self._lock:
            if callback not in self._subscribers:
                self._subscribers.append(callback)

    def unsubscribe(self, callback: Callable[[Alert], None]) -> None:
        """Remove a previously registered callback."""
        with self._lock:
            if callback in self._subscribers:
                self._subscribers.remove(callback)

    # -- raising ----------------------------------------------------------

    def raise_alert(
        self,
        key: str,
        title: str,
        message: str,
        severity: str = SEVERITY_WARNING,
        category: str = "system",
        value: float | None = None,
        threshold: float | None = None,
        **context: Any,
    ) -> Alert | None:
        """
        Raise an alert, subject to deduplication and cooldown.

        Args:
            key: Stable identity for the condition.
            title: Short headline.
            message: Human-readable detail.
            severity: ``INFO``, ``WARNING`` or ``CRITICAL``.
            category: Grouping, e.g. ``"network"`` or ``"system"``.
            value: The observed value that triggered this.
            threshold: The limit that was breached.
            **context: Extra structured detail.

        Returns:
            The alert if it was raised or escalated, otherwise ``None``
            when suppressed as a duplicate or by cooldown.
        """
        if not self._enabled:
            return None

        with self._lock:
            existing = self._active.get(key)

            if existing is not None:
                existing.count += 1

                # An escalation is new information even during cooldown:
                # a warning becoming critical must not be swallowed.
                escalated = SEVERITY_ORDER.get(severity, 0) > existing.rank

                if not escalated:
                    return None

                existing.severity = severity
                existing.message = message
                existing.value = value

                self._emit(existing)

                return existing

            limiter = self._limiters.get(key)

            if limiter is None:
                limiter = RateLimiter(limit=1, period=self._cooldown)
                self._limiters[key] = limiter

            if not limiter.allow():
                return None

            alert = Alert(
                key=key,
                title=title,
                message=message,
                severity=severity,
                category=category,
                value=value,
                threshold=threshold,
                context=context,
            )

            self._active[key] = alert

        self._emit(alert)

        return alert

    def resolve(self, key: str) -> Alert | None:
        """
        Mark an active alert as resolved.

        Returns:
            The resolved alert, or ``None`` if it was not active.
        """
        with self._lock:
            alert = self._active.pop(key, None)

            if alert is None:
                return None

            alert.resolved_at = datetime.now()
            self._history.append(alert)

            # Clear the cooldown so a genuine recurrence is reported
            # promptly rather than being suppressed by the previous run.
            self._limiters.pop(key, None)

        logger.info("Resolved alert %s after %.0fs", key, alert.duration_seconds)

        self._bus.publish(ALERT_RESOLVED, alert)

        return alert

    def _emit(self, alert: Alert) -> None:
        """Log, publish and fan out one alert."""
        level = logger.error if alert.severity == SEVERITY_CRITICAL else logger.warning
        level("%s: %s", alert.title, alert.message)

        Logger.event(
            f"alert.{alert.category}",
            f"{alert.title}: {alert.message}",
            level="ERROR" if alert.severity == SEVERITY_CRITICAL else "WARNING",
        )

        self._bus.publish(ALERT_RAISED, alert)

        with self._lock:
            subscribers = list(self._subscribers)

        for callback in subscribers:
            try:
                callback(alert)
            except Exception as exc:
                logger.debug("Alert subscriber failed: %s", exc)

    # -- threshold evaluation ---------------------------------------------

    def check_threshold(
        self,
        key: str,
        value: float | None,
        threshold: Threshold,
        title: str,
        unit: str = "",
        category: str = "system",
    ) -> Alert | None:
        """
        Evaluate a value against a threshold, raising or resolving.

        This is the single place a limit is applied, so ``direction``
        ("above" for CPU, "below" for signal strength) is honoured
        consistently everywhere.

        Args:
            key: Stable identity for the condition.
            value: Observed value. ``None`` resolves any active alert,
                since an unmeasurable metric is not a breach.
            threshold: The configured limits.
            title: Short headline for the alert.
            unit: Unit appended to values in the message.
            category: Grouping for the alert.

        Returns:
            The alert if one was raised, otherwise ``None``.
        """
        if value is None:
            self.resolve(key)

            return None

        breach = threshold.breach(value)

        if breach is None:
            self.resolve(key)

            return None

        limit = threshold.critical if breach == "critical" else threshold.warning
        comparison = "below" if threshold.direction == "below" else "above"

        return self.raise_alert(
            key=key,
            title=title,
            message=f"{value:g}{unit} is {comparison} the {breach} limit of {limit:g}{unit}",
            severity=SEVERITY_CRITICAL if breach == "critical" else SEVERITY_WARNING,
            category=category,
            value=value,
            threshold=limit,
        )

    # -- the spec's eight conditions --------------------------------------

    def check_system(
        self,
        cpu: float | None = None,
        memory: float | None = None,
        disk: float | None = None,
    ) -> list[Alert]:
        """Evaluate CPU, memory and disk utilisation."""
        checks = (
            ("cpu_percent", cpu, self._thresholds.cpu_percent, "High CPU usage"),
            ("memory_percent", memory, self._thresholds.memory_percent, "High memory usage"),
            ("disk_percent", disk, self._thresholds.disk_percent, "Low disk space"),
        )

        return [
            alert
            for key, value, threshold, title in checks
            if (alert := self.check_threshold(key, value, threshold, title, "%")) is not None
        ]

    def check_latency(self, latency_ms: float | None) -> Alert | None:
        """Evaluate round-trip latency."""
        return self.check_threshold(
            "latency_ms",
            latency_ms,
            self._thresholds.latency_ms,
            "High latency",
            " ms",
            category="network",
        )

    def check_packet_loss(self, percent: float | None) -> Alert | None:
        """Evaluate packet loss."""
        return self.check_threshold(
            "packet_loss",
            percent,
            self._thresholds.packet_loss_percent,
            "Packet loss detected",
            "%",
            category="network",
        )

    def check_jitter(self, jitter_ms: float | None) -> Alert | None:
        """Evaluate latency jitter."""
        return self.check_threshold(
            "jitter_ms",
            jitter_ms,
            self._thresholds.jitter_ms,
            "High jitter",
            " ms",
            category="network",
        )

    def check_wifi_signal(
        self,
        percent: float | None = None,
        rssi: float | None = None,
    ) -> list[Alert]:
        """Evaluate wireless signal quality and strength."""
        raised = []

        alert = self.check_threshold(
            "wifi_signal",
            percent,
            self._thresholds.wifi_signal_percent,
            "Weak Wi-Fi signal",
            "%",
            category="wifi",
        )

        if alert is not None:
            raised.append(alert)

        alert = self.check_threshold(
            "wifi_rssi",
            rssi,
            self._thresholds.wifi_rssi_dbm,
            "Weak Wi-Fi signal",
            " dBm",
            category="wifi",
        )

        if alert is not None:
            raised.append(alert)

        return raised

    def check_utilization(
        self,
        upload_bps: float,
        download_bps: float,
        link_speed_mbps: float | None,
    ) -> Alert | None:
        """
        Evaluate link saturation.

        Utilisation is meaningless without a known link speed, so an
        adapter that does not report one is skipped rather than being
        assigned a fabricated capacity.
        """
        if not link_speed_mbps:
            self.resolve("network_utilization")

            return None

        used_mbps = max(upload_bps, download_bps) / 1_000_000
        percent = min(used_mbps / link_speed_mbps * 100, 100.0)

        alert = self.check_threshold(
            "network_utilization",
            round(percent, 1),
            self._thresholds.network_utilization_percent,
            "Network saturated",
            "%",
            category="network",
        )

        if alert is not None:
            alert.context["throughput"] = bits_to_human(max(upload_bps, download_bps))
            alert.context["link_speed_mbps"] = link_speed_mbps

        return alert

    def adapter_disconnected(self, name: str) -> Alert | None:
        """Raise an alert for an adapter that has gone down."""
        if not self._thresholds.adapter.alert_on_disconnect:
            return None

        return self.raise_alert(
            key=f"adapter.{name}",
            title="Adapter disconnected",
            message=f"{name} is no longer connected",
            severity=SEVERITY_WARNING,
            category="adapter",
            adapter=name,
        )

    def adapter_connected(self, name: str) -> None:
        """Clear a disconnection alert for an adapter that is back up."""
        self.resolve(f"adapter.{name}")

    def internet_lost(self, consecutive_failures: int = 1) -> Alert | None:
        """
        Raise an alert for loss of internet connectivity.

        Waits for the configured number of consecutive failures, because
        a single failed probe is far more often a blip than an outage.
        """
        internet = self._thresholds.internet

        if not internet.alert_on_loss:
            return None

        if consecutive_failures < internet.consecutive_failures_before_alert:
            return None

        return self.raise_alert(
            key="internet",
            title="Internet unavailable",
            message=f"No internet connectivity after {consecutive_failures} checks",
            severity=SEVERITY_CRITICAL,
            category="network",
            failures=consecutive_failures,
        )

    def internet_restored(self) -> None:
        """Clear the internet-outage alert."""
        self.resolve("internet")

    def configuration_changed(self, kind: str, old: Any, new: Any) -> Alert | None:
        """
        Raise an informational alert for an IP, gateway or DNS change.

        Args:
            kind: ``"ip"``, ``"gateway"`` or ``"dns"``.
            old: Previous value.
            new: Current value.
        """
        adapter = self._thresholds.adapter

        permitted = {
            "ip": adapter.alert_on_ip_change,
            "gateway": adapter.alert_on_gateway_change,
            "dns": adapter.alert_on_dns_change,
        }

        if not permitted.get(kind, False):
            return None

        return self.raise_alert(
            key=f"config.{kind}",
            title=f"{kind.upper()} changed",
            message=f"{kind.upper()} changed from {old or 'none'} to {new or 'none'}",
            severity=SEVERITY_INFO,
            category="adapter",
            previous=old,
            current=new,
        )

    # -- queries ----------------------------------------------------------

    def active(self, severity: str | None = None) -> list[Alert]:
        """
        Return active alerts, most severe first.

        Args:
            severity: Only return alerts at this severity.
        """
        with self._lock:
            alerts = list(self._active.values())

        if severity is not None:
            alerts = [alert for alert in alerts if alert.severity == severity]

        return sorted(alerts, key=lambda alert: (-alert.rank, alert.raised_at))

    def history(self, limit: int | None = None) -> list[Alert]:
        """Return resolved alerts, most recent first."""
        with self._lock:
            resolved = list(self._history)

        resolved.reverse()

        return resolved[:limit] if limit else resolved

    def recent(self, limit: int = 20) -> list[Alert]:
        """Return active and resolved alerts together, newest first."""
        combined = self.active() + self.history()
        combined.sort(key=lambda alert: alert.raised_at, reverse=True)

        return combined[:limit]

    @property
    def critical_count(self) -> int:
        """Number of active critical alerts."""
        return len(self.active(SEVERITY_CRITICAL))

    @property
    def warning_count(self) -> int:
        """Number of active warning alerts."""
        return len(self.active(SEVERITY_WARNING))

    def statistics(self) -> dict[str, Any]:
        """Aggregate counts across active and historical alerts."""
        with self._lock:
            active = list(self._active.values())
            resolved = list(self._history)

        by_category: dict[str, int] = {}

        for alert in active + resolved:
            by_category[alert.category] = by_category.get(alert.category, 0) + 1

        return {
            "active": len(active),
            "resolved": len(resolved),
            "critical": sum(1 for a in active if a.severity == SEVERITY_CRITICAL),
            "warning": sum(1 for a in active if a.severity == SEVERITY_WARNING),
            "info": sum(1 for a in active if a.severity == SEVERITY_INFO),
            "by_category": by_category,
        }

    def clear(self) -> None:
        """Discard every alert and reset all cooldowns."""
        with self._lock:
            self._active.clear()
            self._history.clear()
            self._limiters.clear()

    def export(self) -> dict[str, Any]:
        """The full alert picture, for reports and exports."""
        return {
            "statistics": self.statistics(),
            "active": [alert.as_dict() for alert in self.active()],
            "history": [alert.as_dict() for alert in self.history()],
        }

    def __len__(self) -> int:
        return len(self.active())

    def __bool__(self) -> bool:
        return bool(self.active())

    def __repr__(self) -> str:
        return (
            f"AlertManager(active={len(self.active())}, "
            f"critical={self.critical_count}, enabled={self._enabled})"
        )


#: Shared instance, so listeners and the UI observe the same alert state.
alert_manager = AlertManager()
