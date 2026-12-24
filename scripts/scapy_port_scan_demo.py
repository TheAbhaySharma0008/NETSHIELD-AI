#!/usr/bin/env python3
"""Send a small TCP SYN port scan with Scapy, for the live-capture demo.

Only scan a device you own or have permission to scan (your own router, your
own second laptop or phone). Scanning other people's machines can be illegal.
For that reason the target must be a private address (10.x, 172.16-31.x,
192.168.x).

Run it while NetShield is capturing (START_LIVE_CAPTURE.bat). Each SYN goes
out through the captured interface, so NetShield sees your PC's IP touching
many ports and raises PORT_SCAN events, which become an incident.

    venv\\Scripts\\python.exe scripts\\scapy_port_scan_demo.py --target 192.168.1.1
"""
import argparse
import ipaddress
import time

from scapy.all import IP, TCP, conf, send


def main():
    ap = argparse.ArgumentParser(description="Small SYN port scan for the NetShield demo")
    ap.add_argument("--target", required=True, help="private IP of a device you own, e.g. your router")
    ap.add_argument("--ports", default="20-60", help="port range, default 20-60 (41 ports)")
    ap.add_argument("--delay", type=float, default=0.05, help="seconds between packets")
    ap.add_argument("--iface", default=None, help="interface to send on (default: Scapy's default route)")
    a = ap.parse_args()

    if not ipaddress.ip_address(a.target).is_private:
        raise SystemExit("Refusing: the target must be a private address on your own network.")
    lo, hi = (int(x) for x in a.ports.split("-"))
    if not (1 <= lo <= hi <= 65535) or hi - lo > 1000:
        raise SystemExit("Use a port range of at most 1000 ports, e.g. 20-60.")

    iface = a.iface or conf.iface
    print(f"Sending SYN packets to {a.target} ports {lo}-{hi} on {iface} ...")
    for port in range(lo, hi + 1):
        send(IP(dst=a.target) / TCP(sport=40000 + port % 20000, dport=port, flags="S"),
             iface=iface, verbose=False)
        time.sleep(a.delay)
    print(f"Done: {hi - lo + 1} SYN packets sent. Check Events and Incidents in the dashboard.")


if __name__ == "__main__":
    main()
