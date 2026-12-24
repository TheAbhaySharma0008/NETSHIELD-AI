#!/usr/bin/env python3
"""List the network interfaces Scapy can capture on.

Copy the "name" of your Wi-Fi or Ethernet adapter into START_LIVE_CAPTURE.bat
(CAPTURE_INTERFACE). On Windows this needs Npcap installed (https://npcap.com).
"""
from scapy.all import conf, get_if_list

print("Interfaces Scapy can capture on:\n")
try:
    # Windows: show the friendly name and IP next to each device name
    for iface in conf.ifaces.values():
        print(f"  name: {iface.network_name}")
        print(f"        description: {iface.description}   ip: {iface.ip or '-'}\n")
except Exception:
    for name in get_if_list():
        print(f"  name: {name}")
print("Default route uses:", conf.iface)
