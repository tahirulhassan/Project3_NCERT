"""
app.py
SentinelNet - Network Security Monitor
Flask backend.

Endpoints:
  GET  /                      -> dashboard UI
  POST /api/scan/network      -> run an ARP network discovery scan
  POST /api/baseline/trust    -> mark the current scan's devices as trusted (baseline)
  GET  /api/baseline          -> view the current trusted baseline
  POST /api/scan/ports        -> run a port scan against a target host
  GET  /api/history           -> recent scan history (for the activity chart)
"""

from flask import Flask, jsonify, request, render_template

import network_scanner
import port_scanner

app = Flask(__name__)

# Cache of the most recent scan so "trust these devices" can act on it
_last_scan = {"devices": []}


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/scan/network", methods=["POST"])
def api_scan_network():
    data = request.get_json(silent=True) or {}
    interface = data.get("interface", "Ethernet")
    ip_range = data.get("ip_range", "192.168.1.0/24")
    use_demo = data.get("demo", True)  # default to safe demo mode

    result = network_scanner.scan_network(interface, ip_range, use_demo=use_demo)
    _last_scan["devices"] = result["devices"]
    return jsonify(result)


@app.route("/api/baseline/trust", methods=["POST"])
def api_trust_baseline():
    devices = _last_scan.get("devices", [])
    if not devices:
        return jsonify({"error": "No scan results to trust yet. Run a scan first."}), 400
    baseline = network_scanner.save_baseline(devices)
    return jsonify({"trusted_count": len(baseline)})


@app.route("/api/baseline", methods=["GET"])
def api_get_baseline():
    return jsonify(network_scanner.load_baseline())


@app.route("/api/scan/ports", methods=["POST"])
def api_scan_ports():
    data = request.get_json(silent=True) or {}
    target = data.get("target", "").strip()
    if not target:
        return jsonify({"error": "Target host or IP is required."}), 400
    try:
        result = port_scanner.scan_ports(target)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(result)


@app.route("/api/history", methods=["GET"])
def api_history():
    return jsonify(network_scanner.load_history())


if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
