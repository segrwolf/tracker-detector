#!/usr/bin/env python3
"""
Tracker Detector Web — веб-интерфейс для обнаружения BLE-трекеров.
Запускает сканер на MacBook, результаты видны с любого устройства в сети.
"""

import asyncio
import json
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from bleak import BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData
from flask import Flask, jsonify, Response

# ─── Сигнатуры трекеров ───

APPLE_COMPANY_ID = 0x004C
SAMSUNG_COMPANY_ID = 0x0075
TILE_SERVICE_UUIDS = {"0000feed-0000-1000-8000-00805f9b34fb", "0000feec-0000-1000-8000-00805f9b34fb"}
CHIPOLO_SERVICE_UUIDS = {"0000fe33-0000-1000-8000-00805f9b34fb"}
APPLE_FINDMY_TYPES = {0x12, 0x07, 0x05}

TRACKER_NAMES_LOWER = [
    "airtag", "smarttag", "tile", "chipolo", "nut", "tracki",
    "pebblebee", "cube", "orbit", "ping", "finder", "tag"
]


@dataclass
class TrackedDevice:
    address: str
    name: str
    tracker_type: str
    first_seen: str
    last_seen: str
    rssi_history: list = field(default_factory=list)
    seen_count: int = 0
    details: str = ""

    @property
    def avg_rssi(self) -> float:
        if not self.rssi_history:
            return -100
        recent = self.rssi_history[-10:]
        return sum(recent) / len(recent)

    @property
    def estimated_distance(self) -> float:
        rssi = self.avg_rssi
        tx_power = -59
        if rssi == 0:
            return -1
        ratio = (tx_power - rssi) / (10 * 2.0)
        return round(10 ** ratio, 1)

    @property
    def duration_seconds(self) -> float:
        t1 = datetime.fromisoformat(self.first_seen)
        t2 = datetime.fromisoformat(self.last_seen)
        return (t2 - t1).total_seconds()

    @property
    def threat_score(self) -> int:
        score = 0
        if self.tracker_type in ("AirTag", "Find My Tracker"):
            score += 40
        elif self.tracker_type in ("SmartTag", "Tile", "Chipolo"):
            score += 35
        elif self.tracker_type == "Unknown BLE":
            score += 5
        mins = self.duration_seconds / 60
        if mins > 30:
            score += 25
        elif mins > 10:
            score += 15
        elif mins > 3:
            score += 5
        if self.seen_count > 50:
            score += 15
        elif self.seen_count > 20:
            score += 10
        if self.avg_rssi > -50:
            score += 15
        elif self.avg_rssi > -65:
            score += 10
        if not self.name or self.name == "Unknown":
            score += 5
        return min(score, 100)

    def to_dict(self):
        return {
            "address": self.address,
            "name": self.name,
            "type": self.tracker_type,
            "rssi": round(self.avg_rssi),
            "distance": self.estimated_distance,
            "seen_count": self.seen_count,
            "duration": round(self.duration_seconds),
            "threat": self.threat_score,
            "details": self.details,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }


class Scanner:
    def __init__(self):
        self.devices: dict[str, TrackedDevice] = {}
        self.scan_count = 0
        self.start_time = datetime.now().isoformat()
        self.running = False
        self._thread = None

    def identify(self, device: BLEDevice, adv: AdvertisementData):
        name = adv.local_name or device.name or ""
        details = ""
        name_lower = name.lower() if name else ""
        for tn in TRACKER_NAMES_LOWER:
            if tn in name_lower:
                return f"Named: {name}", ""
        if APPLE_COMPANY_ID in adv.manufacturer_data:
            data = adv.manufacturer_data[APPLE_COMPANY_ID]
            if len(data) >= 2:
                msg_type = data[0]
                if msg_type in APPLE_FINDMY_TYPES:
                    if len(data) >= 25:
                        status = data[2] if len(data) > 2 else 0
                        return "AirTag", f"status=0x{status:02x}, {len(data)}B"
                    else:
                        return "Find My Tracker", f"type=0x{msg_type:02x}, {len(data)}B"
                elif msg_type == 0x10:
                    return "Apple Nearby", f"type=0x{msg_type:02x}"
            return "", ""
        if SAMSUNG_COMPANY_ID in adv.manufacturer_data:
            data = adv.manufacturer_data[SAMSUNG_COMPANY_ID]
            return "SmartTag", f"{len(data)}B"
        uuids = set(adv.service_uuids or [])
        if uuids & TILE_SERVICE_UUIDS:
            return "Tile", ""
        if uuids & CHIPOLO_SERVICE_UUIDS:
            return "Chipolo", ""
        if (adv.rssi and adv.rssi > -65) and not name:
            mfr = list(adv.manufacturer_data.keys())
            return "Unknown BLE", f"mfr={[hex(x) for x in mfr]}" if mfr else ""
        return "", ""

    def callback(self, device: BLEDevice, adv: AdvertisementData):
        tracker_type, details = self.identify(device, adv)
        if not tracker_type:
            return
        now = datetime.now().isoformat()
        addr = device.address
        if addr in self.devices:
            d = self.devices[addr]
            d.last_seen = now
            d.seen_count += 1
            if adv.rssi:
                d.rssi_history.append(adv.rssi)
            if details:
                d.details = details
        else:
            self.devices[addr] = TrackedDevice(
                address=addr,
                name=adv.local_name or device.name or "Unknown",
                tracker_type=tracker_type,
                first_seen=now,
                last_seen=now,
                rssi_history=[adv.rssi] if adv.rssi else [],
                seen_count=1,
                details=details,
            )

    async def _scan_loop(self):
        self.running = True
        while self.running:
            try:
                scanner = BleakScanner(detection_callback=self.callback)
                await scanner.start()
                await asyncio.sleep(4)
                await scanner.stop()
                self.scan_count += 1
            except Exception as e:
                print(f"Scan error: {e}")
                await asyncio.sleep(3)

    def _run(self):
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        loop.run_until_complete(self._scan_loop())

    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self.start_time = datetime.now().isoformat()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self):
        self.running = False

    def clear(self):
        self.devices.clear()
        self.scan_count = 0
        self.start_time = datetime.now().isoformat()

    def get_data(self):
        devices = sorted(self.devices.values(), key=lambda d: d.threat_score, reverse=True)
        return {
            "scan_count": self.scan_count,
            "start_time": self.start_time,
            "running": self.running,
            "device_count": len(devices),
            "alert_count": sum(1 for d in devices if d.threat_score >= 40),
            "devices": [d.to_dict() for d in devices],
        }


# ─── Flask App ───

app = Flask(__name__)
scanner = Scanner()

HTML_PAGE = """<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, user-scalable=no">
<title>Tracker Detector</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
  font-family: -apple-system, BlinkMacSystemFont, 'SF Pro', system-ui, sans-serif;
  background: #0a0a0f;
  color: #e0e0e0;
  min-height: 100vh;
  padding: 16px;
  padding-bottom: 80px;
}
.header {
  text-align: center;
  padding: 20px 0 16px;
}
.header h1 {
  font-size: 22px;
  font-weight: 700;
  color: #fff;
  letter-spacing: -0.5px;
}
.header .subtitle {
  font-size: 13px;
  color: #888;
  margin-top: 4px;
}
.stats {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 10px;
  margin: 16px 0;
}
.stat-card {
  background: #16161e;
  border: 1px solid #2a2a35;
  border-radius: 14px;
  padding: 14px 12px;
  text-align: center;
}
.stat-value {
  font-size: 28px;
  font-weight: 700;
  color: #fff;
}
.stat-value.alert { color: #ff4444; }
.stat-value.ok { color: #44ff88; }
.stat-label {
  font-size: 11px;
  color: #888;
  margin-top: 4px;
  text-transform: uppercase;
  letter-spacing: 0.5px;
}
.controls {
  display: flex;
  gap: 10px;
  margin: 16px 0;
}
.btn {
  flex: 1;
  padding: 14px;
  border: none;
  border-radius: 12px;
  font-size: 15px;
  font-weight: 600;
  cursor: pointer;
  transition: all 0.2s;
}
.btn-start { background: #22c55e; color: #000; }
.btn-start:active { background: #16a34a; }
.btn-stop { background: #ef4444; color: #fff; }
.btn-stop:active { background: #dc2626; }
.btn-clear { background: #2a2a35; color: #aaa; }
.btn-clear:active { background: #3a3a45; }
.btn:disabled { opacity: 0.4; cursor: default; }
.status-bar {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: 8px;
  padding: 10px;
  border-radius: 10px;
  margin: 12px 0;
  font-size: 14px;
  font-weight: 500;
}
.status-bar.scanning {
  background: rgba(34, 197, 94, 0.1);
  border: 1px solid rgba(34, 197, 94, 0.3);
  color: #22c55e;
}
.status-bar.stopped {
  background: rgba(239, 68, 68, 0.1);
  border: 1px solid rgba(239, 68, 68, 0.3);
  color: #ef4444;
}
.pulse {
  width: 8px; height: 8px;
  border-radius: 50%;
  background: #22c55e;
  animation: pulse 1.5s infinite;
}
@keyframes pulse {
  0%, 100% { opacity: 1; transform: scale(1); }
  50% { opacity: 0.4; transform: scale(0.8); }
}
.device-list { margin-top: 16px; }
.device-card {
  background: #16161e;
  border: 1px solid #2a2a35;
  border-radius: 14px;
  padding: 16px;
  margin-bottom: 10px;
  transition: all 0.3s;
}
.device-card.danger {
  border-color: rgba(255, 68, 68, 0.4);
  background: rgba(255, 68, 68, 0.05);
}
.device-card.warning {
  border-color: rgba(255, 187, 0, 0.4);
  background: rgba(255, 187, 0, 0.05);
}
.device-card.safe {
  border-color: #2a2a35;
}
.device-top {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
}
.device-type {
  font-size: 16px;
  font-weight: 600;
  color: #fff;
}
.device-name {
  font-size: 13px;
  color: #aaa;
  margin-top: 2px;
}
.threat-badge {
  padding: 4px 10px;
  border-radius: 20px;
  font-size: 13px;
  font-weight: 700;
}
.threat-badge.danger { background: rgba(255,68,68,0.2); color: #ff4444; }
.threat-badge.warning { background: rgba(255,187,0,0.2); color: #ffbb00; }
.threat-badge.safe { background: rgba(68,255,136,0.15); color: #44ff88; }
.device-meta {
  display: grid;
  grid-template-columns: repeat(3, 1fr);
  gap: 8px;
  margin-top: 12px;
}
.meta-item {
  text-align: center;
}
.meta-value {
  font-size: 16px;
  font-weight: 600;
  color: #ddd;
}
.meta-label {
  font-size: 10px;
  color: #666;
  text-transform: uppercase;
  letter-spacing: 0.3px;
}
.device-address {
  font-size: 11px;
  color: #555;
  margin-top: 10px;
  font-family: 'SF Mono', monospace;
  word-break: break-all;
}
.device-details {
  font-size: 11px;
  color: #666;
  margin-top: 4px;
}
.alert-banner {
  background: rgba(255, 68, 68, 0.1);
  border: 1px solid rgba(255, 68, 68, 0.3);
  border-radius: 12px;
  padding: 14px 16px;
  margin: 12px 0;
  text-align: center;
}
.alert-banner h3 { color: #ff4444; font-size: 15px; }
.alert-banner p { color: #cc8888; font-size: 13px; margin-top: 6px; }
.empty-state {
  text-align: center;
  padding: 60px 20px;
  color: #555;
}
.empty-state .icon { font-size: 48px; margin-bottom: 16px; }
.empty-state p { font-size: 14px; line-height: 1.6; }
.section-title {
  font-size: 13px;
  font-weight: 600;
  color: #888;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  margin: 20px 0 10px;
}
</style>
</head>
<body>

<div class="header">
  <h1>Tracker Detector</h1>
  <div class="subtitle">BLE-сканер трекеров</div>
</div>

<div id="status-bar" class="status-bar stopped">
  <span>Остановлен</span>
</div>

<div class="stats">
  <div class="stat-card">
    <div id="s-devices" class="stat-value">0</div>
    <div class="stat-label">Устройств</div>
  </div>
  <div class="stat-card">
    <div id="s-alerts" class="stat-value alert">0</div>
    <div class="stat-label">Тревоги</div>
  </div>
  <div class="stat-card">
    <div id="s-scans" class="stat-value ok">0</div>
    <div class="stat-label">Сканов</div>
  </div>
</div>

<div class="controls">
  <button id="btn-start" class="btn btn-start" onclick="startScan()">Старт</button>
  <button id="btn-stop" class="btn btn-stop" onclick="stopScan()" disabled>Стоп</button>
  <button class="btn btn-clear" onclick="clearData()">Очистить</button>
</div>

<div id="alert-banner" class="alert-banner" style="display:none">
  <h3 id="alert-title"></h3>
  <p>Осмотрите вещи, карманы, автомобиль. Смените локацию для проверки.</p>
</div>

<div id="device-list" class="device-list">
  <div class="empty-state">
    <div class="icon">📡</div>
    <p>Нажмите «Старт» для начала сканирования.<br>Держите сканер включённым 5-10 минут.</p>
  </div>
</div>

<script>
let refreshTimer = null;

async function api(path, method='GET') {
  try {
    const r = await fetch('/api/' + path, { method });
    return await r.json();
  } catch(e) { return null; }
}

async function startScan() {
  await api('start', 'POST');
  document.getElementById('btn-start').disabled = true;
  document.getElementById('btn-stop').disabled = false;
  startRefresh();
}

async function stopScan() {
  await api('stop', 'POST');
  document.getElementById('btn-start').disabled = false;
  document.getElementById('btn-stop').disabled = true;
}

async function clearData() {
  await api('clear', 'POST');
  refresh();
}

function startRefresh() {
  if (refreshTimer) clearInterval(refreshTimer);
  refreshTimer = setInterval(refresh, 2000);
  refresh();
}

function formatDuration(sec) {
  if (sec < 60) return sec + 'с';
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return m + 'м ' + s + 'с';
}

function threatClass(score) {
  if (score >= 70) return 'danger';
  if (score >= 40) return 'warning';
  return 'safe';
}

function threatIcon(score) {
  if (score >= 70) return '🔴';
  if (score >= 40) return '🟡';
  return '🟢';
}

async function refresh() {
  const data = await api('data');
  if (!data) return;

  // Status bar
  const sb = document.getElementById('status-bar');
  if (data.running) {
    sb.className = 'status-bar scanning';
    sb.innerHTML = '<div class="pulse"></div> Сканирование... (' + data.scan_count + ' сканов)';
    document.getElementById('btn-start').disabled = true;
    document.getElementById('btn-stop').disabled = false;
    if (!refreshTimer) startRefresh();
  } else {
    sb.className = 'status-bar stopped';
    sb.innerHTML = 'Остановлен';
    document.getElementById('btn-start').disabled = false;
    document.getElementById('btn-stop').disabled = true;
  }

  // Stats
  document.getElementById('s-devices').textContent = data.device_count;
  document.getElementById('s-alerts').textContent = data.alert_count;
  document.getElementById('s-scans').textContent = data.scan_count;

  // Alert banner
  const ab = document.getElementById('alert-banner');
  if (data.alert_count > 0) {
    ab.style.display = 'block';
    document.getElementById('alert-title').textContent =
      '⚠️ ' + data.alert_count + ' подозрительн' +
      (data.alert_count === 1 ? 'ое устройство' : 'ых устройств') + '!';
  } else {
    ab.style.display = 'none';
  }

  // Device list
  const dl = document.getElementById('device-list');
  if (data.devices.length === 0) {
    dl.innerHTML = '<div class="empty-state"><div class="icon">📡</div>' +
      '<p>' + (data.running ? 'Сканирование... Пока трекеров не обнаружено.' : 'Нажмите «Старт» для сканирования.') + '</p></div>';
    return;
  }

  let html = '';

  const trackers = data.devices.filter(d => d.type !== 'Apple Nearby');
  const nearby = data.devices.filter(d => d.type === 'Apple Nearby');

  if (trackers.length > 0) {
    html += '<div class="section-title">Трекеры / Подозрительные</div>';
    trackers.forEach(d => { html += deviceCard(d); });
  }

  if (nearby.length > 0) {
    html += '<div class="section-title">Apple-устройства рядом (не трекеры)</div>';
    nearby.forEach(d => { html += deviceCard(d); });
  }

  dl.innerHTML = html;
}

function deviceCard(d) {
  const tc = threatClass(d.threat);
  return `
    <div class="device-card ${tc}">
      <div class="device-top">
        <div>
          <div class="device-type">${threatIcon(d.threat)} ${d.type}</div>
          ${d.name && d.name !== 'Unknown' ? '<div class="device-name">' + d.name + '</div>' : ''}
        </div>
        <div class="threat-badge ${tc}">${d.threat}/100</div>
      </div>
      <div class="device-meta">
        <div class="meta-item">
          <div class="meta-value">${d.rssi} dBm</div>
          <div class="meta-label">Сигнал</div>
        </div>
        <div class="meta-item">
          <div class="meta-value">~${d.distance}м</div>
          <div class="meta-label">Расстояние</div>
        </div>
        <div class="meta-item">
          <div class="meta-value">${formatDuration(d.duration)}</div>
          <div class="meta-label">Рядом</div>
        </div>
      </div>
      <div class="device-address">${d.address}</div>
      ${d.details ? '<div class="device-details">' + d.details + '</div>' : ''}
    </div>`;
}

// Auto-start refresh on load
refresh();
refreshTimer = setInterval(refresh, 2000);
</script>
</body>
</html>"""


@app.route("/")
def index():
    return Response(HTML_PAGE, content_type="text/html; charset=utf-8")


@app.route("/api/data")
def api_data():
    return jsonify(scanner.get_data())


@app.route("/api/start", methods=["POST"])
def api_start():
    scanner.start()
    return jsonify({"ok": True})


@app.route("/api/stop", methods=["POST"])
def api_stop():
    scanner.stop()
    return jsonify({"ok": True})


@app.route("/api/clear", methods=["POST"])
def api_clear():
    scanner.clear()
    return jsonify({"ok": True})


if __name__ == "__main__":
    import socket
    # Получаем IP для отображения
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
    except Exception:
        local_ip = "127.0.0.1"
    finally:
        s.close()

    port = 8847
    print("=" * 50)
    print("  TRACKER DETECTOR WEB")
    print("=" * 50)
    print(f"  С компа:    http://localhost:{port}")
    print(f"  С телефона: http://{local_ip}:{port}")
    print(f"  (телефон и Mac должны быть в одном Wi-Fi)")
    print("=" * 50)
    print()

    app.run(host="0.0.0.0", port=port, debug=False)
