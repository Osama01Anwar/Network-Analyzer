"""
Application-wide constants.

Paths mirror those in :mod:`config`; they are re-exported here so that
``utils`` consumers do not have to import the configuration layer.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

APP_NAME: Final = "Network Analyzer"
APP_VERSION: Final = "1.0.0"
APP_DESCRIPTION: Final = "Professional Windows Network Analyzer"

# -- filesystem ------------------------------------------------------------

BASE_PATH: Final = Path(__file__).resolve().parent.parent

CONFIG_PATH: Final = BASE_PATH / "config"
LOG_PATH: Final = BASE_PATH / "logs"
EXPORT_PATH: Final = BASE_PATH / "exports"
CAPTURE_PATH: Final = BASE_PATH / "captures"
DATA_PATH: Final = BASE_PATH / "data"

APPLICATION_LOG: Final = LOG_PATH / "application.log"
ERROR_LOG: Final = LOG_PATH / "errors.log"
EVENT_LOG: Final = LOG_PATH / "events.log"

OUI_DATABASE: Final = DATA_PATH / "oui.json"

# -- timing ----------------------------------------------------------------

REFRESH_INTERVAL: Final = 1.0
DEFAULT_TIMEOUT: Final = 5.0
PING_TIMEOUT: Final = 2.0
SCAN_TIMEOUT: Final = 1.0
DNS_TIMEOUT: Final = 3.0

# -- network defaults ------------------------------------------------------

PING_HOST: Final = "8.8.8.8"
SECONDARY_PING_HOST: Final = "1.1.1.1"

DNS_TEST_HOSTS: Final = ("google.com", "cloudflare.com", "microsoft.com")

CONNECTIVITY_URL: Final = "https://clients3.google.com/generate_204"
CONNECTIVITY_STATUS: Final = 204

DEFAULT_MTU: Final = 1500
MIN_MTU: Final = 576

# -- adapters --------------------------------------------------------------

SUPPORTED_ADAPTERS: Final = (
    "Ethernet",
    "Wireless",
    "Wi-Fi",
    "WLAN",
    "VPN",
    "Virtual",
    "Loopback",
)

ADAPTER_STATUS_UP: Final = "Up"
ADAPTER_STATUS_DOWN: Final = "Down"
ADAPTER_STATUS_UNKNOWN: Final = "Unknown"

# -- Wi-Fi -----------------------------------------------------------------

#: Channel-centre frequencies in MHz for the 2.4 GHz band.
BAND_24_GHZ: Final = (2400, 2500)
BAND_5_GHZ: Final = (4900, 5900)
BAND_6_GHZ: Final = (5925, 7125)

#: RSSI in dBm at which a link is considered each quality tier.
RSSI_EXCELLENT: Final = -50
RSSI_GOOD: Final = -60
RSSI_FAIR: Final = -70
RSSI_WEAK: Final = -80

# -- scanning --------------------------------------------------------------

COMMON_PORTS: Final = (
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    135,
    139,
    143,
    443,
    445,
    587,
    993,
    995,
    1433,
    3306,
    3389,
    5432,
    5900,
    8080,
    8443,
)

#: Well-known services, used to label open ports during a LAN scan.
#: This is the single source of truth; core.scanner re-exports it as
#: ``COMMON_PORTS`` for callers that used the older name.
PORT_SERVICES: Final[dict[int, str]] = {
    20: "FTP Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    135: "MSRPC",
    137: "NetBIOS",
    138: "NetBIOS",
    139: "SMB",
    143: "IMAP",
    161: "SNMP",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    587: "SMTP Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "SQL Server",
    1521: "Oracle",
    1723: "PPTP",
    1883: "MQTT",
    2049: "NFS",
    3306: "MySQL",
    3389: "Remote Desktop",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP Alternate",
    8443: "HTTPS Alternate",
}

MAX_SCAN_WORKERS: Final = 256

# -- severities ------------------------------------------------------------

SEVERITY_INFO: Final = "INFO"
SEVERITY_WARNING: Final = "WARNING"
SEVERITY_CRITICAL: Final = "CRITICAL"

SEVERITIES: Final = (SEVERITY_INFO, SEVERITY_WARNING, SEVERITY_CRITICAL)

# -- export ----------------------------------------------------------------

EXPORT_FORMATS: Final = ("json", "csv", "xlsx", "html", "pdf", "txt")

TIMESTAMP_FORMAT: Final = "%Y-%m-%d %H:%M:%S"
FILENAME_TIMESTAMP_FORMAT: Final = "%Y%m%d_%H%M%S"

# -- units -----------------------------------------------------------------

BYTES_PER_KB: Final = 1024
BITS_PER_KBIT: Final = 1000
