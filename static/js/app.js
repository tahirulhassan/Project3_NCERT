// ===================== Navigation =====================
const navItems = document.querySelectorAll(".nav-item");
const panels = document.querySelectorAll(".panel");
const panelTitle = document.getElementById("panel-title");
const panelDesc = document.getElementById("panel-desc");

const PANEL_META = {
  "panel-discovery": ["Device Discovery", "Scan the local network and see who's really on it."],
  "panel-ports": ["Port Scanner", "Check a host for commonly-attacked open ports."],
  "panel-baseline": ["Trusted Baseline", "Devices you've explicitly marked as known and safe."],
  "panel-about": ["About This Tool", "What SentinelNet does, and what it deliberately does not do."],
};

navItems.forEach(btn => {
  btn.addEventListener("click", () => {
    navItems.forEach(b => b.classList.remove("active"));
    panels.forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    const target = btn.dataset.panel;
    document.getElementById(target).classList.add("active");
    const [title, desc] = PANEL_META[target];
    panelTitle.textContent = title;
    panelDesc.textContent = desc;
  });
});

// ===================== Radar visualization =====================
const radarCanvas = document.getElementById("radar");
const rctx = radarCanvas.getContext("2d");
const RADAR_SIZE = radarCanvas.width;
const CENTER = RADAR_SIZE / 2;
const MAX_R = CENTER - 30;

let sweepAngle = 0;
let sweepRAF = null;
let radarDevices = []; // {angle, r, status}

function drawRadarStatic() {
  rctx.clearRect(0, 0, RADAR_SIZE, RADAR_SIZE);

  // rings
  rctx.strokeStyle = "#223050";
  rctx.lineWidth = 1;
  for (let i = 1; i <= 4; i++) {
    rctx.beginPath();
    rctx.arc(CENTER, CENTER, (MAX_R / 4) * i, 0, Math.PI * 2);
    rctx.stroke();
  }
  // crosshairs
  rctx.beginPath();
  rctx.moveTo(CENTER - MAX_R, CENTER); rctx.lineTo(CENTER + MAX_R, CENTER);
  rctx.moveTo(CENTER, CENTER - MAX_R); rctx.lineTo(CENTER, CENTER + MAX_R);
  rctx.stroke();

  // center node (this device)
  rctx.fillStyle = "#EAF0F7";
  rctx.beginPath();
  rctx.arc(CENTER, CENTER, 4, 0, Math.PI * 2);
  rctx.fill();
}

function drawSweepFrame() {
  drawRadarStatic();

  // sweep gradient wedge
  const grad = rctx.createConicGradient
    ? rctx.createConicGradient(sweepAngle - Math.PI / 2, CENTER, CENTER)
    : null;

  rctx.save();
  rctx.beginPath();
  rctx.moveTo(CENTER, CENTER);
  rctx.arc(CENTER, CENTER, MAX_R, sweepAngle - 0.45, sweepAngle);
  rctx.closePath();
  rctx.fillStyle = "rgba(63, 198, 198, 0.18)";
  rctx.fill();
  rctx.restore();

  // sweep line
  rctx.strokeStyle = "#3FC6C6";
  rctx.lineWidth = 1.5;
  rctx.beginPath();
  rctx.moveTo(CENTER, CENTER);
  rctx.lineTo(CENTER + MAX_R * Math.cos(sweepAngle), CENTER + MAX_R * Math.sin(sweepAngle));
  rctx.stroke();

  // device blips
  radarDevices.forEach(d => {
    const x = CENTER + d.r * Math.cos(d.angle);
    const y = CENTER + d.r * Math.sin(d.angle);
    const color = d.status === "trusted" ? "#3FC6C6" : "#F2A93B";
    rctx.beginPath();
    rctx.arc(x, y, d.status === "unknown" ? 6 : 5, 0, Math.PI * 2);
    rctx.fillStyle = color;
    rctx.shadowColor = color;
    rctx.shadowBlur = 8;
    rctx.fill();
    rctx.shadowBlur = 0;
  });

  sweepAngle += 0.035;
  if (sweepAngle > Math.PI * 2) sweepAngle -= Math.PI * 2;
  sweepRAF = requestAnimationFrame(drawSweepFrame);
}

function startSweep() {
  if (sweepRAF) cancelAnimationFrame(sweepRAF);
  drawSweepFrame();
}

function stopSweep() {
  if (sweepRAF) cancelAnimationFrame(sweepRAF);
  drawRadarStatic();
  radarDevices.forEach(d => {
    const x = CENTER + d.r * Math.cos(d.angle);
    const y = CENTER + d.r * Math.sin(d.angle);
    const color = d.status === "trusted" ? "#3FC6C6" : "#F2A93B";
    rctx.beginPath();
    rctx.arc(x, y, 5, 0, Math.PI * 2);
    rctx.fillStyle = color;
    rctx.fill();
  });
}

function placeDevicesOnRadar(devices) {
  radarDevices = devices.map((d, i) => {
    const angle = (i / Math.max(devices.length, 1)) * Math.PI * 2 + Math.random() * 0.3;
    const r = 40 + Math.random() * (MAX_R - 60);
    return { angle, r, status: d.status };
  });
}

drawRadarStatic();

// Select all text when a field is focused, so typing a new value
// replaces the pre-filled example instead of appending to it.
document.querySelectorAll('.field input[type="text"]').forEach(input => {
  input.addEventListener("focus", () => input.select());
});

// ===================== Discovery scan =====================
const btnScan = document.getElementById("btn-scan");
const btnTrust = document.getElementById("btn-trust");
const radarStatus = document.getElementById("radar-status");
const scanTimestamp = document.getElementById("scan-timestamp");
const deviceTableBody = document.getElementById("device-table-body");
const rogueAlert = document.getElementById("rogue-alert");
const rogueAlertText = document.getElementById("rogue-alert-text");
const modePill = document.getElementById("mode-pill");

const statDevices = document.getElementById("stat-devices");
const statUnknown = document.getElementById("stat-unknown");
const statTrusted = document.getElementById("stat-trusted");

btnScan.addEventListener("click", runNetworkScan);

async function runNetworkScan() {
  const interfaceName = document.getElementById("input-interface").value || "Ethernet";
  const ipRange = document.getElementById("input-range").value || "192.168.1.0/24";
  const demo = document.getElementById("input-demo").checked;

  btnScan.disabled = true;
  btnScan.classList.add("loading");
  radarStatus.textContent = "Scanning…";
  startSweep();

  try {
    const res = await fetch("/api/scan/network", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ interface: interfaceName, ip_range: ipRange, demo }),
    });
    const data = await res.json();
    renderScanResult(data);
  } catch (err) {
    radarStatus.textContent = "Error";
    console.error(err);
  } finally {
    btnScan.disabled = false;
    btnScan.classList.remove("loading");
  }
}

function renderScanResult(data) {
  modePill.textContent = "MODE: " + data.mode.toUpperCase();

  const scanHint = document.getElementById("scan-hint");

  if (data.warning) {
    scanHint.textContent = "⚠ " + data.warning;
    scanHint.style.color = "var(--amber)";
  } else {
    scanHint.textContent = "Demo mode uses simulated network data — safe to run anywhere for a live walkthrough. Turn it off to perform a real ARP scan (requires scapy + Npcap/libpcap and admin/root privileges).";
    scanHint.style.color = "";
  }

  setTimeout(() => {
    stopSweep();
    radarStatus.textContent = "Complete";
  }, 900);

  placeDevicesOnRadar(data.devices);

  const now = new Date(data.scan_time);
  scanTimestamp.textContent = `Last scan: ${now.toLocaleTimeString()} · ${data.duration_ms}ms`;

  statDevices.textContent = data.device_count;
  statUnknown.textContent = data.rogue_count;
  statTrusted.textContent = data.device_count - data.rogue_count;

  // table
  deviceTableBody.innerHTML = "";
  if (data.devices.length === 0) {
    deviceTableBody.innerHTML = `<tr class="empty-row"><td colspan="4">No devices responded.</td></tr>`;
  } else {
    data.devices.forEach(d => {
      const tr = document.createElement("tr");
      const badgeClass = d.status === "trusted" ? "status-trusted" : "status-unknown";
      const badgeLabel = d.status === "trusted" ? "Trusted" : "Unrecognized";
      tr.innerHTML = `
        <td><span class="status-badge ${badgeClass}">${badgeLabel}</span></td>
        <td>${d.ip}</td>
        <td>${d.mac}</td>
        <td>${d.vendor}</td>
      `;
      deviceTableBody.appendChild(tr);
    });
  }

  // rogue alert
  if (data.rogue_count > 0) {
    rogueAlert.classList.remove("hidden");
    rogueAlertText.textContent = data.baseline_established
      ? `${data.rogue_count} device(s) on this network are not in your trusted baseline.`
      : `No baseline set yet — once you trust your known devices, new ones like these will be flagged automatically.`;
  } else {
    rogueAlert.classList.add("hidden");
  }

  btnTrust.disabled = data.devices.length === 0;
}

btnTrust.addEventListener("click", async () => {
  btnTrust.disabled = true;
  btnTrust.textContent = "Saving…";
  try {
    const res = await fetch("/api/baseline/trust", { method: "POST" });
    const data = await res.json();
    btnTrust.textContent = `Trusted ✓ (${data.trusted_count} devices)`;
    loadBaseline();
    setTimeout(() => { btnTrust.textContent = "Trust these devices as baseline"; }, 2500);
  } catch (err) {
    btnTrust.textContent = "Trust these devices as baseline";
  } finally {
    btnTrust.disabled = false;
  }
});

// ===================== Baseline panel =====================
async function loadBaseline() {
  const res = await fetch("/api/baseline");
  const baseline = await res.json();
  const tbody = document.getElementById("baseline-table-body");
  const entries = Object.entries(baseline);
  if (entries.length === 0) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="3">No baseline set yet. Run a scan and click "Trust these devices".</td></tr>`;
    return;
  }
  tbody.innerHTML = "";
  entries.forEach(([mac, info]) => {
    const tr = document.createElement("tr");
    const since = new Date(info.trusted_since).toLocaleString();
    tr.innerHTML = `<td>${mac}</td><td>${info.ip}</td><td>${since}</td>`;
    tbody.appendChild(tr);
  });
}
loadBaseline();

// ===================== Port scanner =====================
const btnPortScan = document.getElementById("btn-portscan");
const portTableBody = document.getElementById("port-table-body");
const ringCanvas = document.getElementById("risk-ring");
const rictx = ringCanvas.getContext("2d");

btnPortScan.addEventListener("click", runPortScan);
document.getElementById("input-target").addEventListener("keydown", e => {
  if (e.key === "Enter") runPortScan();
});

async function runPortScan() {
  const target = document.getElementById("input-target").value.trim();
  if (!target) return;

  btnPortScan.disabled = true;
  btnPortScan.classList.add("loading");
  portTableBody.innerHTML = `<tr class="empty-row"><td colspan="4">Scanning ${target}…</td></tr>`;

  try {
    const res = await fetch("/api/scan/ports", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target }),
    });
    const data = await res.json();
    if (data.error) {
      portTableBody.innerHTML = `<tr class="empty-row"><td colspan="4">${data.error}</td></tr>`;
      return;
    }
    renderPortResult(data);
  } catch (err) {
    portTableBody.innerHTML = `<tr class="empty-row"><td colspan="4">Scan failed. Is the backend running?</td></tr>`;
  } finally {
    btnPortScan.disabled = false;
    btnPortScan.classList.remove("loading");
  }
}

function renderPortResult(data) {
  document.getElementById("ports-open-count").textContent = data.open_count;
  document.getElementById("ports-scanned-count").textContent = data.ports_scanned;
  document.getElementById("ports-target-name").textContent = data.target;
  document.getElementById("ring-score").textContent = data.risk_score;

  drawRiskRing(data.risk_score);

  portTableBody.innerHTML = "";
  const openPorts = data.results.filter(r => r.open);
  const rows = openPorts.length ? openPorts : data.results.slice(0, 6);

  if (openPorts.length === 0) {
    portTableBody.innerHTML = `<tr class="empty-row"><td colspan="4">No commonly-attacked ports were open. Good sign.</td></tr>`;
    return;
  }

  openPorts.forEach(r => {
    const tr = document.createElement("tr");
    tr.innerHTML = `
      <td>${r.port}</td>
      <td>${r.service}</td>
      <td class="state-open">Open</td>
      <td class="risk-${r.risk}">${r.risk.toUpperCase()}</td>
    `;
    portTableBody.appendChild(tr);
  });
}

function drawRiskRing(score) {
  const size = ringCanvas.width;
  const c = size / 2;
  const r = c - 14;
  rictx.clearRect(0, 0, size, size);

  rictx.strokeStyle = "#223050";
  rictx.lineWidth = 12;
  rictx.beginPath();
  rictx.arc(c, c, r, 0, Math.PI * 2);
  rictx.stroke();

  const max = 30; // rough ceiling for visual scaling
  const pct = Math.min(score / max, 1);
  const color = score === 0 ? "#3FC6C6" : score < 8 ? "#3FC6C6" : score < 16 ? "#F2A93B" : "#E8555C";

  rictx.strokeStyle = color;
  rictx.lineWidth = 12;
  rictx.lineCap = "round";
  rictx.beginPath();
  rictx.arc(c, c, r, -Math.PI / 2, -Math.PI / 2 + pct * Math.PI * 2);
  rictx.stroke();

  document.getElementById("ring-score").style.color = color;
}

drawRiskRing(0);
