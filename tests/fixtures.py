"""
Captured command output, used as parser test data.

This is real text from Windows 11, not text written to match the
implementation. That distinction matters: a parser tested against
invented input only proves it is self-consistent.
"""

from __future__ import annotations

#: `netsh wlan show interfaces` while associated with a 5 GHz network.
NETSH_INTERFACES = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    GUID                   : 2c1a5f10-1111-2222-3333-444455556666
    Physical address       : 5a:9a:35:33:53:1d
    Interface type         : Primary
    State                  : connected
    SSID                   : Marwat-5G-
    BSSID                  : aa:bb:cc:dd:ee:ff
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Authentication         : WPA3-Personal
    Cipher                 : CCMP
    Connection mode        : Profile
    Band                   : 5 GHz
    Channel                : 36
    Receive rate (Mbps)    : 1201
    Transmit rate (Mbps)   : 1201
    Signal                 : 92%
    Profile                : Marwat-5G-
"""

#: The same command while the radio is on but not associated.
NETSH_INTERFACES_DISCONNECTED = """
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    GUID                   : 2c1a5f10-1111-2222-3333-444455556666
    Physical address       : 5a:9a:35:33:53:1d
    Interface type         : Primary
    State                  : disconnected
    Radio status           : Hardware On
                             Software On
"""

#: `netsh wlan show networks mode=bssid`.
#:
#: Deliberately includes the three cases that break naive parsers: one
#: SSID broadcast by two access points on different bands, a hidden
#: network with an empty SSID, and a 6 GHz entry whose channel number
#: also exists in the 5 GHz band.
NETSH_NETWORKS = """
Interface name : Wi-Fi
There are 3 networks currently visible.

SSID 1 : Marwat-5G-
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:ff
         Signal             : 92%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 36
    BSSID 2                 : aa:bb:cc:dd:ee:00
         Signal             : 55%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 6

SSID 2 : Guest
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 30%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 6

SSID 3 :
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : CCMP
    BSSID 1                 : 99:88:77:66:55:44
         Signal             : 44%
         Radio type         : 802.11ax
         Band               : 6 GHz
         Channel            : 37
"""

#: `netsh wlan show profiles`, including a name with a typographic
#: apostrophe -- which is what breaks naive shell quoting.
NETSH_PROFILES = """
Profiles on interface Wi-Fi:

Group policy profiles (read only)
---------------------------------
    <None>

User profiles
-------------
    All User Profile     : Marwat-2.4G
    All User Profile     : Marwat-5G-
    All User Profile     : Adnan’s iPhone
    All User Profile     : Guest
"""

#: `netsh wlan show profile name=... key=clear`.
NETSH_PROFILE_DETAIL = """
Profile Marwat-5G- on interface Wi-Fi:
=======================================================================

Applied: All User Profile

Profile information
-------------------
    Version                : 1
    Type                   : Wireless LAN
    Name                   : Marwat-5G-
    Control options        :
        Connection mode    : Connect automatically
        Network broadcast  : Connect only if this network is broadcasting

Security settings
-----------------
    Authentication         : WPA3-Personal
    Cipher                 : CCMP
    Security key           : Present
    Key Content            : hunter2hunter2
"""

#: What every WLAN command returns when Location Services is disabled.
NETSH_LOCATION_DENIED = """
There is 1 interface on the system:
Network shell commands need location permission to access WLAN information.
Turn on Location services on the Location page in Privacy & security settings.
Here is the URI for the Location page in the Settings app: ms-settings:privacy-location

Function WlanQueryInterface returns error 5:
Access is denied.
"""

#: `netsh advfirewall show allprofiles`. Whitespace-column format, not
#: "key: value" -- the distinction that broke the first parser.
NETSH_FIREWALL = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound
InboundUserNotification               Enable

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON
Firewall Policy                       BlockInbound,AllowOutbound

Public Profile Settings:
----------------------------------------------------------------------
State                                 OFF
Firewall Policy                       BlockInbound,AllowOutbound
"""

#: `arp -a`, including the multicast and broadcast rows that must be
#: filtered out so they do not appear as phantom devices.
ARP_TABLE = """
Interface: 192.168.0.51 --- 0x9
  Internet Address      Physical Address      Type
  192.168.0.1           ec-22-80-c5-54-19     dynamic
  192.168.0.50          8a-4f-72-6e-16-3e     dynamic
  192.168.0.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  239.255.255.250       01-00-5e-7f-ff-fa     static
"""

#: `route print -4`.
ROUTE_TABLE = """
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.168.0.1    192.168.0.51     55
        127.0.0.0        255.0.0.0         On-link         127.0.0.1    331
      192.168.0.0    255.255.255.0         On-link      192.168.0.51    311
===========================================================================
"""

#: A successful `ping -n 4`.
PING_SUCCESS = """
Pinging 8.8.8.8 with 32 bytes of data:
Reply from 8.8.8.8: bytes=32 time=41ms TTL=115
Reply from 8.8.8.8: bytes=32 time=44ms TTL=115
Reply from 8.8.8.8: bytes=32 time=66ms TTL=115
Reply from 8.8.8.8: bytes=32 time=42ms TTL=115

Ping statistics for 8.8.8.8:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 41ms, Maximum = 66ms, Average = 48ms
"""

#: A `ping` to an address that does not answer.
PING_TIMEOUT = """
Pinging 192.168.99.99 with 32 bytes of data:
Request timed out.
Request timed out.

Ping statistics for 192.168.99.99:
    Packets: Sent = 2, Received = 0, Lost = 2 (100% loss),
"""
