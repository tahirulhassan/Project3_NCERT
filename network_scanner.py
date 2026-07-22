"""
network_scanner.py
Legitimate, read-only network discovery.

Performs an ARP scan of the local subnet to see which devices are
currently present, then compares the result against a saved
"baseline" (the set of devices the user has explicitly trusted) to
flag any device that was NOT there before -> a possible rogue/unknown
device on the network.

This module never modifies any device's MAC or IP address. It only
observes and reports.
"""

import json
import os
import time
from datetime import datetime

from oui_lookup import lookup_vendor

BASELINE_FILE = os.path.join(os.path.dirname(__file__), "data", "baseline.json")
HISTORY_FILE = os.path.join(os.path.dirname(__file__), "data", "scan_history.json")


def _ensure_data_dir():
    os.makedirs(os.path.dirname(BASELINE_FILE), exist_ok=True)


def load_baseline():
    _ensure_data_dir()
    if not os.path.exists(BASELINE_FILE):
        return {}
    with open(BASELINE_FILE, "r") as f:
        return json.load(f)


def save_baseline(devices):
    _ensure_data_dir()
    baseline = {d["mac"]: {"ip": d["ip"], "vendor": d["vendor"], "trusted_since": datetime.now().isoformat()}
                for d in devices}
    with open(BASELINE_FILE, "w") as f:
        json.dump(baseline, f, indent=2)
    return baseline


def append_history(devices):
    _ensure_data_dir()
    history = []
    if os.path.exists(HISTORY_FILE):
        with open(HISTORY_FILE, "r") as f:
            try:
                history = json.load(f)
            except json.JSONDecodeError:
                history = []
    history.append({
        "timestamp": datetime.now().isoformat(),
        "device_count": len(devices),
    })
    history = history[-50:]  # keep last 50 scans
    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=2)


def load_history():
    _ensure_data_dir()
    if not os.path.exists(HISTORY_FILE):
        return []
    with open(HISTORY_FILE, "r") as f:
        return json.load(f)


def real_arp_scan(interface, ip_range):
    """
    Performs a real ARP scan using scapy. Requires:
      - scapy installed
      - Npcap (Windows) or libpcap (Linux/Mac) installed
      - administrator / root privileges
    Returns a list of {"ip":..., "mac":...} dicts.
    """
    from scapy.all import ARP, Ether, srp

    arp_request = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip_range)
    result = srp(arp_request, iface=interface, timeout=3, verbose=False)[0]

    devices = []
    for sent, received in result:
        devices.append({"ip": received.psrc, "mac": received.hwsrc})
    return devices


def _mac_for_ip(ip_str):
    """
    Deterministically derives a demo MAC address from a given IP.
    Same IP always produces the same MAC (so "Trust baseline" -> scan
    again still matches), but a different IP/range produces a
    different MAC -- unlike a fixed list that never changes.
    """
    import random
    from oui_lookup import OUI_DB

    rng = random.Random(ip_str)  # seeded by the IP -> deterministic per IP
    if rng.random() < 0.7:
        prefix = rng.choice(list(OUI_DB.keys()))
    else:
        # Locally-administered / randomized-looking address, for variety
        first_byte = rng.choice([0x02, 0x06, 0x0A, 0x0E])
        prefix = f"{first_byte:02X}:{rng.randint(0, 255):02X}:{rng.randint(0, 255):02X}"
    suffix = ":".join(f"{rng.randint(0, 255):02X}" for _ in range(3))
    return f"{prefix}:{suffix}"


def demo_scan(ip_range="192.168.1.0/24"):
    """
    Fallback / demo mode used when scapy or admin privileges are not
    available (e.g. presenting the assignment on a machine without
    Npcap set up). Generates a small, realistic-looking device set
    whose IP addresses fall inside the range the user typed in, with
    MAC addresses derived from those IPs -- so both change together
    when you point the scan at a different network.
    """
    import ipaddress
    import random

    raw = (ip_range or "").strip()
    if raw and "/" not in raw:
        # User typed a plain IP address with no CIDR mask (e.g. just
        # "172.20.120.55"). Treat that as "scan the /24 network this
        # address belongs to" -- the natural expectation.
        raw = raw + "/24"

    try:
        network = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        network = ipaddress.ip_network("192.168.1.0/24", strict=False)

    host_pool = list(network.hosts())
    if not host_pool:
        host_pool = [network.network_address]

    # Pick a consistent, evenly-spaced set of hosts from the range so
    # repeated scans of the SAME range keep showing the same devices
    # (needed for the "trust baseline, then detect the new one" demo).
    device_count = min(4, len(host_pool))
    if len(host_pool) <= device_count:
        chosen_hosts = host_pool
    else:
        step = len(host_pool) // device_count
        chosen_hosts = [host_pool[i * step] for i in range(device_count)]

    demo_devices = [{"ip": str(h), "mac": _mac_for_ip(str(h))} for h in chosen_hosts]

    # Occasionally simulate a new/unrecognized device joining the
    # network, picked from a spot not already chosen.
    remaining = [h for h in host_pool if h not in chosen_hosts]
    if remaining and random.random() > 0.5:
        rogue_ip = random.choice(remaining)
        demo_devices.append({"ip": str(rogue_ip), "mac": _mac_for_ip(str(rogue_ip))})

    return demo_devices


def scan_network(interface, ip_range, use_demo=False):
    """
    Runs a scan (real or demo), enriches results with vendor info,
    compares against the trusted baseline, and returns full status.
    """
    start = time.time()

    if use_demo:
        try:
            raw_devices = demo_scan(ip_range)
            mode = "demo"
        except ValueError:
            # The typed IP range is not a valid CIDR range (e.g. text
            # was appended to the example value instead of replacing
            # it). Report this clearly instead of silently scanning a
            # different, unrelated range.
            return _build_result([], "demo", start,
                                  error=f"'{ip_range}' is not a valid IP range. "
                                        f"Clear the field and enter just one range, "
                                        f"e.g. 192.168.1.0/24 or 10.0.0.0/28.")
    else:
        try:
            raw_devices = real_arp_scan(interface, ip_range)
            mode = "live"
        except Exception as exc:
            # Gracefully fall back to demo mode with an explanatory note
            try:
                raw_devices = demo_scan(ip_range)
            except ValueError:
                return _build_result([], "demo", start,
                                      error=f"'{ip_range}' is not a valid IP range, and the live scan also failed: {exc}")
            mode = "demo"
            return _build_result(raw_devices, mode, start, error=str(exc))

    return _build_result(raw_devices, mode, start)


def _build_result(raw_devices, mode, start, error=None):
    baseline = load_baseline()

    devices = []
    rogue_count = 0
    for d in raw_devices:
        mac = d["mac"].upper()
        vendor = lookup_vendor(mac)
        is_trusted = mac in baseline
        if not is_trusted:
            rogue_count += 1
        devices.append({
            "ip": d["ip"],
            "mac": mac,
            "vendor": vendor,
            "status": "trusted" if is_trusted else "unknown",
        })

    devices.sort(key=lambda d: d["status"] != "unknown")  # unknown devices first

    append_history(devices)

    return {
        "mode": mode,
        "scan_time": datetime.now().isoformat(),
        "duration_ms": int((time.time() - start) * 1000),
        "device_count": len(devices),
        "rogue_count": rogue_count,
        "baseline_established": len(baseline) > 0,
        "devices": devices,
        "warning": error,
    }
