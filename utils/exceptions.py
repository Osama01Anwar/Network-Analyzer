"""
Exception hierarchy for the Network Analyzer.

Every exception derives from :class:`NetworkAnalyzerError`, so callers can
catch the whole family with one clause while still being able to handle
specific failures. Nothing here inherits from ``SystemExit`` or
``KeyboardInterrupt``, so a broad ``except NetworkAnalyzerError`` never
swallows a shutdown request.
"""

from __future__ import annotations


class NetworkAnalyzerError(Exception):
    """Base class for every error raised by this application."""


# -- configuration ---------------------------------------------------------


class ConfigurationError(NetworkAnalyzerError):
    """Raised when a configuration file is missing, malformed or invalid."""


class ProfileNotFoundError(ConfigurationError):
    """Raised when a named settings profile does not exist."""


# -- privileges and platform ----------------------------------------------


class PermissionDeniedError(NetworkAnalyzerError):
    """Raised when an operation requires Administrator privileges."""


class UnsupportedPlatformError(NetworkAnalyzerError):
    """Raised when a feature is used on a platform that cannot support it."""


class DependencyMissingError(NetworkAnalyzerError):
    """
    Raised when an optional runtime component is unavailable.

    The common case is Npcap, which scapy needs for ARP scanning and
    packet capture and which cannot be installed from pip.
    """


# -- adapters and connections ---------------------------------------------


class AdapterError(NetworkAnalyzerError):
    """Base class for adapter-related failures."""


class AdapterNotFoundError(AdapterError):
    """Raised when no adapter matches the requested name, MAC or address."""


class AdapterDisabledError(AdapterError):
    """Raised when an operation targets an administratively disabled adapter."""


class ConnectionError_(NetworkAnalyzerError):
    """
    Base class for connection-related failures.

    Named with a trailing underscore so it cannot shadow the built-in
    ``ConnectionError`` for anyone doing ``from utils.exceptions import *``.
    """


class InternetUnavailableError(ConnectionError_):
    """Raised when internet connectivity is required but absent."""


class GatewayUnreachableError(ConnectionError_):
    """Raised when the default gateway does not respond."""


# -- Wi-Fi -----------------------------------------------------------------


class WiFiError(NetworkAnalyzerError):
    """Base class for wireless failures."""


class WiFiUnavailableError(WiFiError):
    """Raised when the machine has no usable wireless interface."""


class ScanError(WiFiError):
    """Raised when a wireless scan fails or times out."""


class ProfileError(WiFiError):
    """Raised when adding, deleting or connecting to a Wi-Fi profile fails."""


# -- diagnostics and scanning ---------------------------------------------


class DiagnosticsError(NetworkAnalyzerError):
    """Base class for diagnostic failures."""


class PingError(DiagnosticsError):
    """Raised when a ping cannot be executed at all, as distinct from a timeout."""


class ResolutionError(DiagnosticsError):
    """Raised when a hostname or reverse DNS lookup fails."""


class ScannerError(NetworkAnalyzerError):
    """Raised when a LAN scan cannot be performed."""


class InvalidNetworkError(ScannerError):
    """Raised when a target network or CIDR range is not valid."""


# -- speed test ------------------------------------------------------------


class SpeedTestError(NetworkAnalyzerError):
    """Raised when a speed test cannot be completed."""


class NoServersError(SpeedTestError):
    """Raised when no speed-test server can be reached."""


# -- reporting and export --------------------------------------------------


class ExportError(NetworkAnalyzerError):
    """Raised when data cannot be written to the requested format."""


class UnsupportedFormatError(ExportError):
    """Raised when an unknown export format is requested."""


class ReportError(NetworkAnalyzerError):
    """Raised when a report cannot be generated."""


# -- plugins ---------------------------------------------------------------


class PluginError(NetworkAnalyzerError):
    """Raised when a plugin fails to load or execute."""


#: Exported names, so ``from utils.exceptions import *`` stays predictable.
__all__ = [
    "NetworkAnalyzerError",
    "ConfigurationError",
    "ProfileNotFoundError",
    "PermissionDeniedError",
    "UnsupportedPlatformError",
    "DependencyMissingError",
    "AdapterError",
    "AdapterNotFoundError",
    "AdapterDisabledError",
    "ConnectionError_",
    "InternetUnavailableError",
    "GatewayUnreachableError",
    "WiFiError",
    "WiFiUnavailableError",
    "ScanError",
    "ProfileError",
    "DiagnosticsError",
    "PingError",
    "ResolutionError",
    "ScannerError",
    "InvalidNetworkError",
    "SpeedTestError",
    "NoServersError",
    "ExportError",
    "UnsupportedFormatError",
    "ReportError",
    "PluginError",
]
