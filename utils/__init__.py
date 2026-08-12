"""
Utility package for the Network Analyzer.

Formatting, validation, timing and privilege helpers live in submodules
and are imported explicitly, so a name's origin is visible at the call
site::

    from utils.converters import bits_to_human
    from utils.validators import validate_network

The exception hierarchy is re-exported here, because those names are
caught throughout the application.
"""

from __future__ import annotations

from utils.exceptions import (
    AdapterDisabledError,
    AdapterError,
    AdapterNotFoundError,
    ConfigurationError,
    ConnectionError_,
    DependencyMissingError,
    DiagnosticsError,
    ExportError,
    GatewayUnreachableError,
    InternetUnavailableError,
    InvalidNetworkError,
    NetworkAnalyzerError,
    NoServersError,
    PermissionDeniedError,
    PingError,
    PluginError,
    ProfileError,
    ProfileNotFoundError,
    ReportError,
    ResolutionError,
    ScanError,
    ScannerError,
    SpeedTestError,
    UnsupportedFormatError,
    UnsupportedPlatformError,
    WiFiError,
    WiFiUnavailableError,
)

__all__ = [
    "AdapterDisabledError",
    "AdapterError",
    "AdapterNotFoundError",
    "ConfigurationError",
    "ConnectionError_",
    "DependencyMissingError",
    "DiagnosticsError",
    "ExportError",
    "GatewayUnreachableError",
    "InternetUnavailableError",
    "InvalidNetworkError",
    "NetworkAnalyzerError",
    "NoServersError",
    "PermissionDeniedError",
    "PingError",
    "PluginError",
    "ProfileError",
    "ProfileNotFoundError",
    "ReportError",
    "ResolutionError",
    "ScanError",
    "ScannerError",
    "SpeedTestError",
    "UnsupportedFormatError",
    "UnsupportedPlatformError",
    "WiFiError",
    "WiFiUnavailableError",
]
