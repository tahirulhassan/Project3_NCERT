# SentinelNet — Network Security Monitor

A small, defensive network-security dashboard built with Python (Flask) on
the backend and a custom radar-themed UI on the frontend.

## What it does

SentinelNet performs three legitimate, read-only cybersecurity functions:

1. **Device Discovery** — runs an ARP scan of the local subnet to see which
   devices are currently on the network (IP, MAC, vendor).
2. **Rogue / Unknown Device Detection** — compares every scan against a
   saved "trusted baseline." Any device that isn't in the baseline is
   immediately flagged as unrecognized — the same core idea used in real
   asset-management and intrusion-detection tools.
3. **Port Exposure Scanning** — runs a standard TCP connect-scan against a
   target host across a fixed list of well-known ports, and rates the risk
   of what's exposed (e.g. Telnet/RDP/SMB = high risk, HTTPS = low risk).

**What it deliberately does NOT do:** it never changes any device's MAC or
IP address, never impersonates another device on the network, and never
sends exploit or attack traffic. Every action is observation-only.

## Project structure

```
sentinelnet/
├── app.py                 # Flask app & API routes
├── network_scanner.py     # ARP discovery + baseline comparison
├── port_scanner.py        # TCP connect-scan port scanner
├── oui_lookup.py          # Offline MAC-vendor lookup
├── requirements.txt
├── templates/
│   └── index.html
├── static/
│   ├── css/style.css
│   └── js/app.js
└── data/                  # created automatically (baseline.json, scan_history.json)
```

## Setup

```bash
# 1. Create a virtual environment (recommended)
python -m venv venv
venv\Scripts\activate        # Windows
# source venv/bin/activate   # macOS/Linux

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
python app.py
```

Then open **http://127.0.0.1:5000** in your browser.

## Demo Mode vs. Live Mode

The dashboard starts in **Demo Mode** (toggle in the Device Discovery
panel). Demo Mode uses simulated network data so you can walk through the
full experience — including the rogue-device alert — on any machine,
without special privileges.

To run a **real** ARP scan of your own network:

1. Install [Npcap](https://npcap.com/) (Windows) or make sure `libpcap` is
   available (macOS/Linux).
2. Run `python app.py` from a terminal with **administrator/root**
   privileges (ARP scanning requires raw socket access).
3. Turn off Demo Mode, set your correct network **Interface** name (e.g.
   `Ethernet`, `Wi-Fi`, `eth0`) and your **IP range** (e.g.
   `192.168.1.0/24`), then click **Run Scan**.

Real port scans (the Port Scanner panel) work out of the box with no
special privileges — it only uses standard TCP `connect()` calls.

## How rogue-device detection works

1. Run a scan while your network is in its normal, known state.
2. Click **"Trust these devices as baseline"** — this saves each device's
   MAC address, last known IP, and vendor to `data/baseline.json`.
3. From then on, every new scan is compared against that baseline. Any MAC
   address that isn't in it is shown as **Unrecognized** and triggers the
   alert banner — exactly what you'd want to know if an unfamiliar device
   joined your Wi-Fi.

## Notes for the assignment write-up

- **Cybersecurity concept demonstrated:** network asset discovery,
  baseline-based anomaly/rogue-device detection, and attack-surface
  (open port) assessment with risk rating — all standard building blocks
  of network security monitoring and vulnerability assessment tooling.
- **Techniques used:** ARP request/response (Scapy), TCP connect-scanning
  (Python `socket`), OUI-prefix vendor identification, and baseline-diffing
  for anomaly detection.
- **Safety:** the tool is entirely passive/observational — no spoofing,
  no address changes, no exploitation, no traffic beyond what a normal
  device generates by joining a network or opening a TCP connection.
