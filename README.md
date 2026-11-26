# fitbit-air-mac

**Direct macOS BLE + Golden Gate (DTLS 1.2 / CoAP) client, haptic notifier, live dashboard, and protocol research toolkit for the Google Fitbit Air (`GW9C8`).**

No iPhone/Android companion app. No cloud API. No OAuth. No cloud key extraction.

```text
macOS (CoreBluetooth + libgg_explorer.dylib)          Google Fitbit Air (GW9C8)
───────────────────────────────────────────────────────────────────────────────
Heart Rate (0x180D / 0x2A37)   ◀── 1 Hz live BPM ─────────  PPG Sensor
CoreBluetooth readRSSI()       ◀── 1 Hz proximity dBm ────  BLE Radio
BondSecure (abbafd03)          ──▶ BLE link encryption ──▶  LinkStatus = 0x03
ConfirmationService (ac2f2845) ──▶ write 0x00 ───────────▶  Unlocks Gattlink
Gattlink (abbaff01 / abbaff02) ◀══ IPv4/UDP/DTLS/CoAP ═══▶  Golden Gate Stack
  • GET  /device/info          ◀── Battery % & mV, FW ────  DeviceInfo
  • POST /settings             ──▶ Haptic buzz + restore ▶  Vibration Motor
  • POST /eventsSecure         ◀── Live wrs- (off-wrist) ─  Wrist Detection
```

---

## Why This Exists

Existing open-source Fitbit Air tools either:
- run only on **iOS or Android** (`airbuzz-app`, `pebble`, `AirBridge`, `cuff`), or
- only read passive **BLE Heart Rate** on desktop (`Fitbit-Air-OBS-Overlay`).

This project unlocks **full bidirectional Golden Gate DTLS 1.2 + CoAP directly from macOS** by combining `BondSecure` (`abbafd03`), `GattDatabaseConfirmationService` (`ac2f0145` → `0x00` to `ac2f2845`), and the public `BOOTSTRAP` PSK fallback — packaged as a lightweight C11 shared library (`libgg_explorer.dylib`) driven from Python (`bleak` + FastAPI).

---

## Features

- **Mac → Wrist Haptics (`fitbit_buzz.py` & REST API):** Buzz your Fitbit Air directly from your terminal, build scripts, timers, or AI coding agents (`tap`, `double`, `triple`). Always reads current haptic intensity first, refuses to override `OFF`, and verifies restoration.
- **Live Local Web Dashboard (`fitbit_controller.py` → `http://127.0.0.1:8765`):**
  - Real-time **1 Hz Heart Rate** sparkline & optional high-BPM wrist buzz alert
  - Real-time **1 Hz BLE Proximity (RSSI)** meter & **touchless Hand-Hover gestures** (hold wrist near MacBook → toggle system Mute, Play/Pause Spotify/Music, Next/Prev Slide, Volume, with haptic wrist confirmation)
  - Live **Wrist-Off (`wrs-`)** event detection over CoAP `/eventsSecure` (e.g. auto-pause media or sleep display when removing the band)
  - Live **Battery % & voltage (mV)** from `GET /device/info`
  - Optional **Haptic Breathing Pacer**
- **Reverse-Engineering & Protocol Toolkit:** Read-only GATT dumper, 869-route CoAP endpoint scanner, schemaless protobuf wire decoder, native Swift `readRSSI()` benchmark, and pure-Python iOS PacketLogger (`.pklg`) analyzer.

---

## Requirements

- macOS with Bluetooth permission granted to your Terminal (or IDE) in **System Settings → Privacy & Security → Bluetooth**
- [uv](https://docs.astral.sh/uv/) (`brew install uv`), `cmake` (`brew install cmake`), and Xcode Command Line Tools (`xcode-select --install`)
- **On your Fitbit Air (one-time setup in Google Health app):**
  1. Open **Google Health → Devices (top-left) → Fitbit Air → Share heart rate** and toggle it **ON** (this exposes the band's BLE services to macOS).
  2. Turn **Bluetooth OFF** on your phone while using Golden Gate from your Mac (the Fitbit Air allows one active Golden Gate session at a time; a clean handoff runs automatically on exit so your phone reconnects afterward).

---

## Quick Start

### 1. Build the native macOS Golden Gate library (~10 seconds)

```bash
./scripts/build.sh
```

This fetches Google/Fitbit's open-source [Golden Gate](https://github.com/Google-Health-API/golden-gate) stack (Apache-2.0) at a pinned commit and compiles `build/libgg_explorer.dylib`.

### 2. Buzz your Fitbit Air from the terminal

```bash
uv run fitbit_buzz.py --mode double   # or --mode tap
```

### 3. Launch the Live Mac Controller & Web Dashboard

```bash
uv run fitbit_controller.py
```

Open **http://127.0.0.1:8765/** — or trigger wrist alerts from any script/agent:

```bash
# Example: buzz your wrist when a long command finishes
npm run build && curl -s -X POST "http://127.0.0.1:8765/api/buzz?mode=double"
```

---

## Toolkit Overview

| File | Description |
| :--- | :--- |
| `core/gg_explorer.c`, `core/gg_explorer.h` | C11 Golden Gate (`Gattlink → IPv4/UDP → DTLS 1.2 → CoAP`) shared library for macOS |
| `fitbit_controller.py` + `static/index.html` | Live macOS BLE/CoAP daemon, WebSocket dashboard, hover gestures, `wrs-` triggers & `/api/buzz` |
| `fitbit_buzz.py` | Standalone CLI haptic buzz tool (`tap` / `double`) with verified intensity restoration |
| `ble_scan.py` | BLE scanner (`--watch`, `--auto`, `--inspect`) and read-only full GATT dumper |
| `gg_explore.py` | Read-only Golden Gate DTLS + CoAP client & incoming band-request logger |
| `coap_deep_scan.py` | 600+ route read-only CoAP endpoint enumerator |
| `live_monitor.py` | Simultaneous all-channel BLE + CoAP event listener (`0x2A37`, `/eventsSecure`, `4eee1c00`) |
| `rssi_probe.swift` | Native Swift `CBPeripheral.readRSSI()` sampling-rate & dynamics benchmark |
| `pklg_analyze.py` | Pure-Python Apple PacketLogger (`.pklg` / iOS `sysdiagnose_*.tar.gz`) BLE ATT analyzer |
| `proto_dump.py` | Minimal schemaless protobuf wire-format decoder |
| `docs/FINDINGS.md` | Full technical findings from Firmware `67.20001.253.2` (GATT table, 869-route CoAP audit, `wrs-`, raw IMU verdict) |

---

## Protocol Findings Summary

See **[docs/FINDINGS.md](docs/FINDINGS.md)** for full details:
- **Raw IMU / Accelerometer / Gyroscope:** Not exposed over BLE or CoAP on production Firmware `67.20001.253.2` (confirmed across 869 CoAP routes and all-channel live captures; double-tap also stays on-device).
- **10 real CoAP roots mapped:** `/helloworld`, `/device/info` & `/device/state`, `/settings` & `/settings/capabilities`, `/sync/dump` & `/sync/status` & `/sync/config`, `/exercise` (`/capabilities`, `/sessions`, `/metrics`), `/sb/records`, `/liveactivity`, `/alarms`, `/time`, `/aspen/info`.
- **Undocumented BLE service discovered:** `4eee1c00-4133-479b-8663-02c84bdc14be` (7 characteristics, `c01`–`c07`).

---

## Credits & Disclaimer

- Built on [Google-Health-API/golden-gate](https://github.com/Google-Health-API/golden-gate) (Apache-2.0).
- Informed by prior community research in [octavi42/airbuzz-app](https://github.com/octavi42/airbuzz-app), [medpar/pebble](https://github.com/medpar/pebble), [jotx19/fitbit-air-ble-protocol](https://github.com/jotx19/fitbit-air-ble-protocol), and [paceaitian/fitbit-air-notification-bridge](https://github.com/paceaitian/fitbit-air-notification-bridge).
- **Disclaimer:** Independent interoperability research. Not affiliated with, endorsed by, or supported by Google LLC or Fitbit. Use only with hardware you own, at your own risk.
