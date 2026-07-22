"""
port_scanner.py
Legitimate TCP connect-scan port scanner.

Uses only Python's standard `socket` library to attempt a TCP
connection to a fixed, well-known list of ports on a target the user
specifies. This is the same non-intrusive technique used by basic
network-audit tools to answer "what services are exposed on this
host?" -- it does not exploit anything, brute force anything, or
send malformed/attack packets of any kind.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

# port -> (service name, risk level, note)
COMMON_PORTS = {
    21:   ("FTP",              "high",   "Unencrypted file transfer; credentials sent in plaintext."),
    22:   ("SSH",               "low",    "Encrypted remote access. Ensure key-based auth is used."),
    23:   ("Telnet",            "high",   "Unencrypted remote access; should be disabled."),
    25:   ("SMTP",              "medium", "Mail relay; ensure it isn't an open relay."),
    53:   ("DNS",               "low",    "Name resolution service."),
    80:   ("HTTP",              "medium", "Unencrypted web traffic; prefer HTTPS."),
    110:  ("POP3",              "medium", "Often unencrypted mail retrieval."),
    135:  ("MS RPC",            "high",   "Common target for Windows exploits; restrict exposure."),
    139:  ("NetBIOS",           "high",   "Legacy file sharing; frequent attack surface."),
    143:  ("IMAP",              "medium", "Often unencrypted mail retrieval."),
    443:  ("HTTPS",             "low",    "Encrypted web traffic."),
    445:  ("SMB",               "high",   "File sharing; historically exploited (e.g. ransomware worms)."),
    3306: ("MySQL",             "high",   "Database port; should not be exposed publicly."),
    3389: ("RDP",               "high",   "Remote desktop; frequent brute-force target."),
    5432: ("PostgreSQL",        "high",   "Database port; should not be exposed publicly."),
    5900: ("VNC",               "high",   "Remote desktop; often weakly authenticated."),
    8080: ("HTTP-Alt / Proxy",  "medium", "Alternate web/proxy port."),
    8443: ("HTTPS-Alt",         "low",    "Alternate encrypted web port."),
}


def _scan_one_port(target, port, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((target, port))
        is_open = result == 0
    except socket.error:
        is_open = False
    finally:
        sock.close()

    name, risk, note = COMMON_PORTS.get(port, ("Unknown", "low", ""))
    return {
        "port": port,
        "service": name,
        "open": is_open,
        "risk": risk if is_open else "n/a",
        "note": note,
    }


def scan_ports(target, ports=None, timeout=0.6, max_workers=32):
    """
    Scans `target` across `ports` (defaults to COMMON_PORTS keys).
    Returns a list of per-port results plus a summary.
    """
    if ports is None:
        ports = list(COMMON_PORTS.keys())

    try:
        socket.gethostbyname(target)
    except socket.gaierror:
        raise ValueError(f"Could not resolve host: {target}")

    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(_scan_one_port, target, p, timeout) for p in ports]
        for f in as_completed(futures):
            results.append(f.result())

    results.sort(key=lambda r: r["port"])
    open_ports = [r for r in results if r["open"]]
    risk_score = sum({"high": 3, "medium": 2, "low": 1, "n/a": 0}[r["risk"]] for r in open_ports)

    return {
        "target": target,
        "ports_scanned": len(ports),
        "open_count": len(open_ports),
        "risk_score": risk_score,
        "results": results,
    }
