"""
Application configuration: filesystem layout and validated settings.

JSON files under ``config/`` are the source of truth. They are parsed
into pydantic models so that a malformed or hand-edited file fails
immediately, with a message naming the offending field, rather than
surfacing later as a confusing ``TypeError`` deep inside a manager.

Pydantic is used *only* here, at the configuration boundary. Runtime
domain objects stay ``@dataclass(slots=True)``, matching the rest of the
codebase and avoiding validation overhead on hot paths such as the
per-second monitor sample.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Final

from pydantic import BaseModel, ConfigDict, Field, ValidationError

BASE_DIR: Final = Path(__file__).resolve().parent

CONFIG_DIR: Final = BASE_DIR / "config"
LOG_DIR: Final = BASE_DIR / "logs"
EXPORT_DIR: Final = BASE_DIR / "exports"
CAPTURE_DIR: Final = BASE_DIR / "captures"
DATA_DIR: Final = BASE_DIR / "data"
REPORT_DIR: Final = EXPORT_DIR / "reports"

SETTINGS_FILE: Final = CONFIG_DIR / "settings.json"
LOGGING_FILE: Final = CONFIG_DIR / "logging.json"
THRESHOLDS_FILE: Final = CONFIG_DIR / "thresholds.json"
PROFILES_FILE: Final = CONFIG_DIR / "profiles.json"

#: Directories created on startup. Everything the app writes lives here.
MANAGED_DIRECTORIES: Final = (
    LOG_DIR,
    EXPORT_DIR,
    CAPTURE_DIR,
    DATA_DIR,
    REPORT_DIR,
)


class ConfigurationError(Exception):
    """Raised when a configuration file is missing or invalid."""


class _Model(BaseModel):
    """Base for config models: reject unknown keys so typos are caught."""

    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------
# settings.json
# --------------------------------------------------------------------------


class ApplicationSettings(_Model):
    name: str = "Windows Network Analyzer"
    version: str = "1.0.0"
    theme: str = "dark"


class MonitorSettings(_Model):
    interval_seconds: float = Field(default=1.0, gt=0)
    history_size: int = Field(default=3600, gt=0)
    autostart: bool = False


class DashboardSettings(_Model):
    refresh_per_second: float = Field(default=1.0, gt=0)
    event_log_lines: int = Field(default=12, ge=1)
    show_devices: bool = True
    show_speedtest: bool = True


class ConnectionSettings(_Model):
    ping_host: str = "8.8.8.8"
    ping_count: int = Field(default=4, ge=1)
    timeout_seconds: int = Field(default=5, ge=1)
    connectivity_url: str = "https://clients3.google.com/generate_204"
    public_ip_url: str = "https://ipapi.co/json/"
    public_ip_cache_seconds: int = Field(default=300, ge=0)


class WiFiSettings(_Model):
    backend: str = "netsh"
    scan_timeout_seconds: int = Field(default=8, ge=1)
    auto_refresh_seconds: int = Field(default=15, ge=1)


class ScannerSettings(_Model):
    timeout_seconds: float = Field(default=1.0, gt=0)
    max_workers: int = Field(default=64, ge=1, le=512)
    default_ports: list[int] = Field(default_factory=list)
    resolve_hostnames: bool = True
    vendor_lookup: bool = True


class SpeedTestSettings(_Model):
    enabled: bool = True
    history_size: int = Field(default=100, ge=1)
    auto_select_server: bool = True


class ListenerSettings(_Model):
    adapter_interval_seconds: float = Field(default=5.0, gt=0)
    connection_interval_seconds: float = Field(default=5.0, gt=0)
    internet_interval_seconds: float = Field(default=10.0, gt=0)
    signal_interval_seconds: float = Field(default=5.0, gt=0)
    profile_interval_seconds: float = Field(default=30.0, gt=0)
    bandwidth_interval_seconds: float = Field(default=1.0, gt=0)
    dns_interval_seconds: float = Field(default=30.0, gt=0)
    gateway_interval_seconds: float = Field(default=15.0, gt=0)


class AlertSettings(_Model):
    enabled: bool = True
    desktop_notifications: bool = True
    cooldown_seconds: int = Field(default=60, ge=0)
    max_history: int = Field(default=500, ge=1)


class ExportSettings(_Model):
    default_format: str = "json"
    directory: str = "exports"
    timestamp_filenames: bool = True


class PluginSettings(_Model):
    enabled: bool = True
    geoip: bool = True
    vendor_lookup: bool = True
    notifications: bool = True


class Settings(_Model):
    """Validated contents of ``config/settings.json``."""

    application: ApplicationSettings = Field(default_factory=ApplicationSettings)
    monitor: MonitorSettings = Field(default_factory=MonitorSettings)
    dashboard: DashboardSettings = Field(default_factory=DashboardSettings)
    connection: ConnectionSettings = Field(default_factory=ConnectionSettings)
    wifi: WiFiSettings = Field(default_factory=WiFiSettings)
    scanner: ScannerSettings = Field(default_factory=ScannerSettings)
    speedtest: SpeedTestSettings = Field(default_factory=SpeedTestSettings)
    listeners: ListenerSettings = Field(default_factory=ListenerSettings)
    alerts: AlertSettings = Field(default_factory=AlertSettings)
    export: ExportSettings = Field(default_factory=ExportSettings)
    plugins: PluginSettings = Field(default_factory=PluginSettings)


# --------------------------------------------------------------------------
# logging.json
# --------------------------------------------------------------------------


class LoggingSettings(_Model):
    """Validated contents of ``config/logging.json``."""

    level: str = "INFO"
    console: bool = True
    console_level: str = "INFO"
    rotation: str = "10 MB"
    retention: str = "30 days"
    compression: str = "zip"
    backtrace: bool = True
    diagnose: bool = False


# --------------------------------------------------------------------------
# thresholds.json
# --------------------------------------------------------------------------


class Threshold(_Model):
    """
    A warning/critical pair for one metric.

    ``direction`` is ``"above"`` for metrics where a high value is bad
    (CPU, latency) and ``"below"`` where a low value is bad (signal
    strength, throughput).
    """

    warning: float | None = None
    critical: float | None = None
    direction: str = "above"

    def breach(self, value: float) -> str | None:
        """
        Classify ``value`` against this threshold.

        Returns:
            ``"critical"``, ``"warning"``, or ``None`` if within limits.
        """
        below = self.direction == "below"

        for level, limit in (("critical", self.critical), ("warning", self.warning)):
            if limit is None:
                continue

            if (value <= limit) if below else (value >= limit):
                return level

        return None


class BandwidthThreshold(_Model):
    download_warning: float | None = None
    upload_warning: float | None = None
    direction: str = "below"


class AdapterThresholds(_Model):
    alert_on_disconnect: bool = True
    alert_on_ip_change: bool = True
    alert_on_gateway_change: bool = True
    alert_on_dns_change: bool = True


class InternetThresholds(_Model):
    alert_on_loss: bool = True
    consecutive_failures_before_alert: int = Field(default=2, ge=1)


class Thresholds(_Model):
    """Validated contents of ``config/thresholds.json``."""

    cpu_percent: Threshold = Field(default_factory=Threshold)
    memory_percent: Threshold = Field(default_factory=Threshold)
    disk_percent: Threshold = Field(default_factory=Threshold)
    latency_ms: Threshold = Field(default_factory=Threshold)
    packet_loss_percent: Threshold = Field(default_factory=Threshold)
    jitter_ms: Threshold = Field(default_factory=Threshold)
    wifi_signal_percent: Threshold = Field(default_factory=Threshold)
    wifi_rssi_dbm: Threshold = Field(default_factory=Threshold)
    network_utilization_percent: Threshold = Field(default_factory=Threshold)
    bandwidth_mbps: BandwidthThreshold = Field(default_factory=BandwidthThreshold)
    adapter: AdapterThresholds = Field(default_factory=AdapterThresholds)
    internet: InternetThresholds = Field(default_factory=InternetThresholds)


# --------------------------------------------------------------------------
# Loader
# --------------------------------------------------------------------------


class Config:
    """
    Loads, validates and caches the application's configuration files.

    Parsed models are cached because the dashboard and listeners read
    settings on every tick. Call :meth:`reload` after editing a file on
    disk.
    """

    def __init__(self) -> None:
        self._settings: Settings | None = None
        self._logging: LoggingSettings | None = None
        self._thresholds: Thresholds | None = None
        self._profiles: dict[str, Any] | None = None

        self.create_directories()

    # -- filesystem -------------------------------------------------------

    @staticmethod
    def create_directories() -> None:
        """Create every directory the application writes to."""
        for directory in MANAGED_DIRECTORIES:
            directory.mkdir(parents=True, exist_ok=True)

    # -- raw json ---------------------------------------------------------

    @staticmethod
    def load(path: Path) -> dict[str, Any]:
        """
        Read and parse a JSON file.

        Returns an empty dict if the file is absent, so that a fresh
        checkout falls back to the model defaults instead of failing.

        Raises:
            ConfigurationError: If the file exists but is not valid JSON.
        """
        if not path.exists():
            return {}

        try:
            with path.open("r", encoding="utf-8") as handle:
                return json.load(handle)
        except json.JSONDecodeError as exc:
            raise ConfigurationError(f"{path.name} is not valid JSON: {exc}") from exc

    @staticmethod
    def save(path: Path, data: dict[str, Any]) -> None:
        """Write ``data`` to ``path`` as indented JSON."""
        path.parent.mkdir(parents=True, exist_ok=True)

        with path.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=4)
            handle.write("\n")

    @staticmethod
    def _validate(model: type[Any], path: Path, data: dict[str, Any]) -> Any:
        """Build a model from ``data``, reporting the file on failure."""
        try:
            return model.model_validate(data)
        except ValidationError as exc:
            details = "; ".join(
                f"{'.'.join(str(p) for p in error['loc'])}: {error['msg']}"
                for error in exc.errors()
            )
            raise ConfigurationError(f"{path.name} is invalid -- {details}") from exc

    # -- validated views --------------------------------------------------

    @property
    def settings(self) -> Settings:
        """Validated ``settings.json``."""
        if self._settings is None:
            self._settings = self._validate(Settings, SETTINGS_FILE, self.load(SETTINGS_FILE))

        return self._settings

    @property
    def logging(self) -> LoggingSettings:
        """Validated ``logging.json``."""
        if self._logging is None:
            self._logging = self._validate(LoggingSettings, LOGGING_FILE, self.load(LOGGING_FILE))

        return self._logging

    @property
    def thresholds(self) -> Thresholds:
        """Validated ``thresholds.json``."""
        if self._thresholds is None:
            self._thresholds = self._validate(
                Thresholds, THRESHOLDS_FILE, self.load(THRESHOLDS_FILE)
            )

        return self._thresholds

    @property
    def profiles(self) -> dict[str, Any]:
        """Raw ``profiles.json`` contents."""
        if self._profiles is None:
            self._profiles = self.load(PROFILES_FILE)

        return self._profiles

    # -- profiles ---------------------------------------------------------

    def apply_profile(self, name: str) -> Settings:
        """
        Overlay a named profile from ``profiles.json`` onto the settings.

        Args:
            name: Profile key, e.g. ``"diagnostic"``.

        Returns:
            The newly built :class:`Settings`.

        Raises:
            ConfigurationError: If the profile does not exist.
        """
        available = self.profiles.get("profiles", {})

        if name not in available:
            known = ", ".join(sorted(available)) or "none defined"
            raise ConfigurationError(f"Unknown profile {name!r}. Available: {known}")

        merged = _deep_merge(self.load(SETTINGS_FILE), available[name])
        merged.pop("description", None)

        self._settings = self._validate(Settings, SETTINGS_FILE, merged)

        return self._settings

    def reload(self) -> None:
        """Discard cached models so the next access re-reads from disk."""
        self._settings = None
        self._logging = None
        self._thresholds = None
        self._profiles = None


def _deep_merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Recursively merge ``overlay`` into a copy of ``base``."""
    result = dict(base)

    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value

    return result


#: Shared configuration instance used across the application.
config = Config()
