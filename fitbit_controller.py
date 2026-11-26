#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = [
#   "bleak>=0.22",
#   "fastapi>=0.115",
#   "uvicorn>=0.32",
#   "websockets>=13.0",
# ]
# ///
"""
Fitbit Air Mac Controller — 100% local MacBook <-> Google Fitbit Air daemon & web dashboard.

Features:
  - Live 1 Hz Heart Rate (BLE 0x2A37)
  - Live 1 Hz Proximity RSSI (CoreBluetooth readRSSI) -> Touchless Hover-Over-Mac Gestures
  - Live Golden Gate DTLS 1.2 + CoAP:
      * Battery % & voltage (mV) via GET /device/info
      * Instant Wrist-Off / Wrist-On push events (wrs- / wrs+) via /eventsSecure
      * MacBook -> Wrist Haptic Feedback (tap / double / triple) via POST /settings
  - Local HTTP API & WebSocket dashboard at http://127.0.0.1:8765
"""

from __future__ import annotations

import asyncio
import ctypes
import json
import struct
import subprocess
import time
import uuid as _uuid
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import uvicorn
from bleak import BleakClient, BleakScanner
from fastapi import FastAPI, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel

from proto_dump import decode_proto

BASE_DIR = Path(__file__).parent
LIB_PATH = BASE_DIR / "build" / "libgg_explorer.dylib"
STATIC_DIR = BASE_DIR / "static"

TARGET_NAME = "Google Fitbit Air"
GG_TX_UUID = "abbaff01-e56a-484c-b832-8b17cf6cbfe8"
GG_RX_UUID = "abbaff02-e56a-484c-b832-8b17cf6cbfe8"
HR_CHAR_UUID = "00002a37-0000-1000-8000-00805f9b34fb"
BOND_SECURE_UUID = "abbafd03-e56a-484c-b832-8b17cf6cbfe8"
CONFIRM_PTR_UUID = "ac2f0145-8182-4be5-91e0-2992e6b40ebb"

COAP_GET = 1
COAP_POST = 2
COAP_PUT = 3
HAPTIC_QUERY = bytes([10, 1, 1])
SETTING_PREFIX = bytes([10, 4, 10, 2, 8])

TX_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
LOG_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p)
INC_CB_TYPE = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.c_uint8, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t
)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def decode_haptic(data: bytes) -> int:
    if len(data) == 6 and data[:5] == SETTING_PREFIX and data[5] in (1, 2, 3):
        return data[5]
    return 0


def encode_haptic(first: int, second: int = 0) -> bytes:
    out = SETTING_PREFIX + bytes([first])
    if second:
        out += SETTING_PREFIX + bytes([second])
    return out


def parse_hr(data: bytes) -> int:
    if len(data) < 2:
        return 0
    if data[0] & 0x01 and len(data) >= 3:
        return struct.unpack_from("<H", data, 1)[0]
    return data[1]


def decode_event_codes(raw: bytes) -> list[str]:
    codes = []
    try:
        for f in decode_proto(raw):
            if f["field"] == 1 and f["type"] == "varint":
                b = f["value"].to_bytes(4, "big")
                codes.append(b.decode("ascii") if all(32 <= x < 127 for x in b) else b.hex())
    except Exception:
        pass
    return codes


def parse_device_info(raw: bytes) -> dict[str, Any]:
    info: dict[str, Any] = {}
    try:
        for f in decode_proto(raw):
            fn, val = f["field"], f.get("value")
            if fn == 4:
                info["fw_major"] = val
            elif fn == 5:
                info["fw_minor"] = val
            elif fn == 12:
                info["battery_mv"] = val
            elif fn == 13:
                info["battery_pct"] = val
            elif fn == 17:
                info["model_id"] = val
    except Exception:
        pass
    return info


def run_mac_action(action: str) -> str:
    """Execute a safe native macOS system action via osascript / pmset."""
    scripts = {
        "mute_toggle": 'set cur to output muted of (get volume settings)\nset volume output muted (not cur)\nreturn not cur',
        "volume_up": 'set cur to output volume of (get volume settings)\nset volume output volume (cur + 10)',
        "volume_down": 'set cur to output volume of (get volume settings)\nset volume output volume (cur - 10)',
        "play_pause": (
            'if application "Spotify" is running then\n'
            '  tell application "Spotify" to playpause\n'
            'else if application "Music" is running then\n'
            '  tell application "Music" to playpause\n'
            'else\n'
            '  tell application "System Events" to key code 49\n'
            'end if'
        ),
        "pause_media": (
            'if application "Spotify" is running then\n'
            '  tell application "Spotify" to pause\n'
            'end if\n'
            'if application "Music" is running then\n'
            '  tell application "Music" to pause\n'
            'end if'
        ),
        "next_slide": 'tell application "System Events" to key code 124',
        "prev_slide": 'tell application "System Events" to key code 123',
        "notification": 'display notification "Fitbit Air Hand-Hover erkannt!" with title "Fitbit Air Controller"',
    }
    if action == "none":
        return "none"
    if action == "sleep_display":
        subprocess.Popen(["pmset", "displaysleepnow"])
        return "display_sleep"
    script = scripts.get(action)
    if not script:
        return f"unknown:{action}"
    try:
        res = subprocess.run(["osascript", "-e", script], capture_output=True, text=True, timeout=3.0)
        if res.returncode != 0:
            return f"err:{res.stderr.strip()[:80]}"
        return f"ok:{res.stdout.strip() or action}"
    except Exception as exc:
        return f"err:{exc}"


def load_gg_lib() -> ctypes.CDLL:
    lib = ctypes.CDLL(str(LIB_PATH))
    lib.gg_explorer_create.argtypes = [ctypes.c_size_t, TX_CB_TYPE, LOG_CB_TYPE, INC_CB_TYPE, ctypes.c_void_p]
    lib.gg_explorer_create.restype = ctypes.c_void_p
    lib.gg_explorer_start.argtypes = [ctypes.c_void_p]
    lib.gg_explorer_start.restype = ctypes.c_int
    lib.gg_explorer_rx.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t]
    lib.gg_explorer_rx.restype = ctypes.c_int
    lib.gg_explorer_is_connected.argtypes = [ctypes.c_void_p]
    lib.gg_explorer_is_connected.restype = ctypes.c_int
    lib.gg_explorer_request.argtypes = [
        ctypes.c_void_p, ctypes.c_uint8, ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint8), ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.gg_explorer_request.restype = ctypes.c_int
    lib.gg_explorer_handoff.argtypes = [ctypes.c_void_p]
    lib.gg_explorer_handoff.restype = None
    lib.gg_explorer_destroy.argtypes = [ctypes.c_void_p]
    lib.gg_explorer_destroy.restype = None
    return lib


class ConfigUpdate(BaseModel):
    hover_enabled: bool | None = None
    hover_threshold_dbm: int | None = None
    hover_action: str | None = None
    hover_cooldown_s: float | None = None
    hover_haptic_confirm: bool | None = None
    wrist_off_action: str | None = None
    away_enabled: bool | None = None
    away_threshold_dbm: int | None = None
    away_action: str | None = None
    hr_alert_enabled: bool | None = None
    hr_alert_bpm: int | None = None
    pacer_enabled: bool | None = None
    pacer_interval_s: float | None = None


class FitbitAirController:
    def __init__(self) -> None:
        self.lib = load_gg_lib()
        self.ws_clients: set[WebSocket] = set()
        self.running = True

        self.status: str = "scanning"
        self.ble_connected: bool = False
        self.dtls_connected: bool = False
        self.bpm: int | None = None
        self.rssi: int | None = None
        self.battery_pct: int | None = None
        self.battery_mv: int | None = None
        self.firmware: str | None = None
        self.wrist_state: str = "unknown"  # on_wrist | off_wrist | unknown

        self.hr_history: deque[dict[str, Any]] = deque(maxlen=120)
        self.rssi_history: deque[dict[str, Any]] = deque(maxlen=120)
        self.event_log: deque[dict[str, Any]] = deque(maxlen=60)

        self.config: dict[str, Any] = {
            "hover_enabled": True,
            "hover_threshold_dbm": -39,
            "hover_action": "mute_toggle",
            "hover_cooldown_s": 3.5,
            "hover_haptic_confirm": True,
            "wrist_off_action": "pause_media",
            "away_enabled": False,
            "away_threshold_dbm": -64,
            "away_action": "pause_media",
            "hr_alert_enabled": False,
            "hr_alert_bpm": 115,
            "pacer_enabled": False,
            "pacer_interval_s": 6.0,
        }

        self._ex: int | None = None
        self._coap_lock = asyncio.Lock()
        self._last_hover_trigger = 0.0
        self._hover_armed = True
        self._last_away_trigger = 0.0
        self._away_armed = True
        self._last_hr_alert = 0.0
        self._last_pacer = 0.0
        self._bg_task: asyncio.Task | None = None

    def log_event(self, kind: str, message: str) -> None:
        item = {"ts": datetime.now().strftime("%H:%M:%S"), "kind": kind, "message": message}
        self.event_log.appendleft(item)
        print(f"[{item['ts']}] [{kind}] {message}", flush=True)

    def snapshot(self) -> dict[str, Any]:
        return {
            "type": "state",
            "status": self.status,
            "ble_connected": self.ble_connected,
            "dtls_connected": self.dtls_connected,
            "bpm": self.bpm,
            "rssi": self.rssi,
            "battery_pct": self.battery_pct,
            "battery_mv": self.battery_mv,
            "firmware": self.firmware,
            "wrist_state": self.wrist_state,
            "config": self.config,
            "hr_history": list(self.hr_history),
            "rssi_history": list(self.rssi_history),
            "event_log": list(self.event_log),
        }

    async def broadcast(self) -> None:
        if not self.ws_clients:
            return
        payload = json.dumps(self.snapshot())
        dead = []
        for ws in list(self.ws_clients):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.ws_clients.discard(ws)

    async def _coap_req(self, method: int, path: str, payload: bytes = b"", timeout_ms: int = 2500) -> tuple[int, int, bytes]:
        if not self._ex or not self.lib.gg_explorer_is_connected(self._ex):
            return -10, 0, b""
        out_code = ctypes.c_uint8(0)
        out_buf = (ctypes.c_uint8 * 2048)()
        out_len = ctypes.c_size_t(0)
        p_arr = (ctypes.c_uint8 * len(payload))(*payload) if payload else None
        st = await asyncio.to_thread(
            self.lib.gg_explorer_request,
            self._ex, method, path.encode("utf-8"),
            p_arr, len(payload), timeout_ms,
            ctypes.byref(out_code), out_buf, 2048, ctypes.byref(out_len),
        )
        raw = bytes(out_buf[: min(out_len.value, 2048)]) if st == 0 else b""
        return st, out_code.value, raw

    async def refresh_device_info(self) -> None:
        async with self._coap_lock:
            st, code, raw = await self._coap_req(COAP_GET, "/device/info", b"", 2500)
        if st == 0 and (code >> 5) == 2:
            info = parse_device_info(raw)
            if "battery_pct" in info:
                self.battery_pct = info["battery_pct"]
            if "battery_mv" in info:
                self.battery_mv = info["battery_mv"]
            if "fw_major" in info and "fw_minor" in info:
                self.firmware = f"67.20001.{info['fw_major']}.{info['fw_minor']}"

    async def trigger_buzz(self, mode: str = "tap", reason: str = "manual") -> dict[str, Any]:
        if not self._ex or not self.lib.gg_explorer_is_connected(self._ex):
            return {"ok": False, "error": "DTLS not connected"}
        async with self._coap_lock:
            st, code, raw = await self._coap_req(COAP_PUT, "/settings", HAPTIC_QUERY, 2500)
            orig = decode_haptic(raw) if st == 0 and (code >> 5) == 2 else 0
            if orig not in (2, 3):
                return {"ok": False, "error": f"Haptic setting unavailable ({orig})"}
            alt = 5 - orig
            try:
                if mode == "tap":
                    await self._coap_req(COAP_POST, "/settings", encode_haptic(alt, orig), 2500)
                elif mode == "triple":
                    for i in range(3):
                        await self._coap_req(COAP_POST, "/settings", encode_haptic(alt), 2500)
                        await asyncio.sleep(0.35)
                        await self._coap_req(COAP_POST, "/settings", encode_haptic(orig), 2500)
                        if i < 2:
                            await asyncio.sleep(0.35)
                else:  # double
                    await self._coap_req(COAP_POST, "/settings", encode_haptic(alt), 2500)
                    await asyncio.sleep(0.75)
                    await self._coap_req(COAP_POST, "/settings", encode_haptic(orig), 2500)
            finally:
                st2, code2, raw2 = await self._coap_req(COAP_PUT, "/settings", HAPTIC_QUERY, 2500)
                final = decode_haptic(raw2) if st2 == 0 and (code2 >> 5) == 2 else 0
                if final != orig:
                    await self._coap_req(COAP_POST, "/settings", encode_haptic(orig), 2500)
        self.log_event("haptic", f"Buzz ({mode}) gesendet [{reason}]")
        await self.broadcast()
        return {"ok": True, "mode": mode}

    async def _handle_rssi(self, val: int) -> None:
        self.rssi = val
        now = time.monotonic()
        self.rssi_history.append({"t": round(now, 1), "v": val})

        # Hover gesture with 4 dB hysteresis
        thr = int(self.config["hover_threshold_dbm"])
        if val <= thr - 4:
            self._hover_armed = True
        if (
            self.config["hover_enabled"]
            and self._hover_armed
            and val >= thr
            and (now - self._last_hover_trigger) >= float(self.config["hover_cooldown_s"])
        ):
            self._hover_armed = False
            self._last_hover_trigger = now
            act = str(self.config["hover_action"])
            res = await asyncio.to_thread(run_mac_action, act)
            self.log_event("gesture", f"Hand-Hover ({val} dBm >= {thr}) -> {act} ({res})")
            if self.config["hover_haptic_confirm"] and self.dtls_connected:
                asyncio.create_task(self.trigger_buzz("tap", reason="gesture_confirm"))

        # Walk-away trigger
        away_thr = int(self.config["away_threshold_dbm"])
        if val >= away_thr + 6:
            self._away_armed = True
        if (
            self.config["away_enabled"]
            and self._away_armed
            and val <= away_thr
            and (now - self._last_away_trigger) >= 15.0
        ):
            self._away_armed = False
            self._last_away_trigger = now
            act = str(self.config["away_action"])
            res = await asyncio.to_thread(run_mac_action, act)
            self.log_event("away", f"Weggegangen ({val} dBm <= {away_thr}) -> {act} ({res})")

    async def _handle_wrist_event(self, code_str: str) -> None:
        if code_str == "wrs-":
            self.wrist_state = "off_wrist"
            act = str(self.config["wrist_off_action"])
            res = await asyncio.to_thread(run_mac_action, act)
            self.log_event("wrist", f"Band abgenommen (wrs-) -> {act} ({res})")
        elif code_str == "wrs+":
            self.wrist_state = "on_wrist"
            self.log_event("wrist", "Band wieder angelegt (wrs+)")
        else:
            self.log_event("coap", f"Band-Event: {code_str}")
        await self.broadcast()

    async def run_forever(self) -> None:
        loop = asyncio.get_running_loop()
        while self.running:
            self.status = "scanning"
            self.ble_connected = False
            self.dtls_connected = False
            await self.broadcast()
            try:
                dev = await BleakScanner.find_device_by_name(TARGET_NAME, timeout=8.0)
                if not dev:
                    await asyncio.sleep(2.0)
                    continue

                self.status = "connecting"
                self.log_event("ble", f"Gefunden: {dev.name}, verbinde...")
                await self.broadcast()

                tx_queue: asyncio.Queue[bytes] = asyncio.Queue()

                @TX_CB_TYPE
                def on_tx(_ctx, ptr, length):
                    loop.call_soon_threadsafe(tx_queue.put_nowait, ctypes.string_at(ptr, length))

                @LOG_CB_TYPE
                def on_log(_ctx, kind_b, msg_b):
                    k = kind_b.decode("utf-8", errors="replace")
                    m = msg_b.decode("utf-8", errors="replace")
                    if k == "tls_psk" and "Matched" in m:
                        loop.call_soon_threadsafe(self.log_event, "dtls", m)

                @INC_CB_TYPE
                def on_incoming(_ctx, method, path_b, ptr, plen):
                    path = path_b.decode("utf-8", errors="replace")
                    raw = ctypes.string_at(ptr, plen) if plen > 0 and ptr else b""
                    if "event" in path.lower():
                        for ec in decode_event_codes(raw):
                            asyncio.run_coroutine_threadsafe(self._handle_wrist_event(ec), loop)

                async with BleakClient(dev, timeout=15.0) as client:
                    self.ble_connected = True
                    self.status = "handshaking"
                    max_pkt = max(20, min(client.mtu_size - 3, 244))
                    self.log_event("ble", f"Verbunden (MTU={client.mtu_size})")
                    await self.broadcast()

                    # BondSecure + ConfirmationService
                    await client.read_gatt_char(BOND_SECURE_UUID)
                    ptr = bytes(await client.read_gatt_char(CONFIRM_PTR_UUID))
                    if len(ptr) == 16:
                        await client.write_gatt_char(str(_uuid.UUID(bytes=ptr)), b"\x00", response=True)

                    # Subscribe live HR (1 Hz)
                    def on_hr(_sender, data: bytearray):
                        bpm = parse_hr(bytes(data))
                        if bpm > 0:
                            self.bpm = bpm
                            if self.wrist_state == "unknown":
                                self.wrist_state = "on_wrist"
                            self.hr_history.append({"t": round(time.monotonic(), 1), "v": bpm})
                            now = time.monotonic()
                            if (
                                self.config["hr_alert_enabled"]
                                and bpm >= int(self.config["hr_alert_bpm"])
                                and (now - self._last_hr_alert) >= 20.0
                                and self.dtls_connected
                            ):
                                self._last_hr_alert = now
                                asyncio.create_task(self.trigger_buzz("double", reason=f"HR {bpm} BPM"))
                            asyncio.create_task(self.broadcast())

                    await client.start_notify(HR_CHAR_UUID, on_hr)

                    # Start Golden Gate DTLS 1.2 stack
                    ex = self.lib.gg_explorer_create(max_pkt, on_tx, on_log, on_incoming, None)
                    self._ex = ex

                    async def tx_worker():
                        while True:
                            pkt = await tx_queue.get()
                            try:
                                await client.write_gatt_char(GG_TX_UUID, pkt, response=False)
                            except Exception:
                                break

                    tx_task = asyncio.create_task(tx_worker())

                    def on_rx(_sender, data: bytearray):
                        arr = (ctypes.c_uint8 * len(data)).from_buffer(data)
                        self.lib.gg_explorer_rx(ex, arr, len(data))

                    await client.start_notify(GG_RX_UUID, on_rx)
                    self.lib.gg_explorer_start(ex)

                    dl = time.monotonic() + 8.0
                    while time.monotonic() < dl and not self.lib.gg_explorer_is_connected(ex):
                        await asyncio.sleep(0.05)

                    if self.lib.gg_explorer_is_connected(ex):
                        self.dtls_connected = True
                        self.status = "connected"
                        self.log_event("dtls", "DTLS 1.2 + CoAP aktiv!")
                        await self.refresh_device_info()
                    else:
                        self.status = "ble_only"
                        self.log_event("dtls", "DTLS Timeout (nur BLE HR + RSSI aktiv)")
                    await self.broadcast()

                    last_info = time.monotonic()
                    try:
                        while self.running and client.is_connected:
                            self.dtls_connected = bool(self.lib.gg_explorer_is_connected(ex))
                            try:
                                rssi_val = await asyncio.wait_for(client._backend.get_rssi(), timeout=2.5)
                                await self._handle_rssi(int(rssi_val))
                            except Exception:
                                pass

                            now = time.monotonic()
                            if self.dtls_connected and (now - last_info) >= 60.0:
                                last_info = now
                                await self.refresh_device_info()

                            if (
                                self.config["pacer_enabled"]
                                and self.dtls_connected
                                and (now - self._last_pacer) >= float(self.config["pacer_interval_s"])
                            ):
                                self._last_pacer = now
                                asyncio.create_task(self.trigger_buzz("tap", reason="breathing_pacer"))

                            await self.broadcast()
                            await asyncio.sleep(0.25)
                    finally:
                        self._ex = None
                        self.dtls_connected = False
                        try:
                            self.lib.gg_explorer_handoff(ex)
                            await asyncio.sleep(0.8)
                        except Exception:
                            pass
                        tx_task.cancel()
                        self.lib.gg_explorer_destroy(ex)
            except Exception as exc:
                self.log_event("error", f"Verbindung getrennt/Fehler: {exc}")
                await asyncio.sleep(2.5)


controller = FitbitAirController()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    controller._bg_task = asyncio.create_task(controller.run_forever())
    yield
    controller.running = False
    if controller._bg_task:
        controller._bg_task.cancel()


app = FastAPI(title="Fitbit Air Mac Controller", lifespan=lifespan)


@app.get("/")
async def index():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/state")
async def api_state():
    return JSONResponse(controller.snapshot())


@app.post("/api/config")
async def api_config(cfg: ConfigUpdate):
    updates = {k: v for k, v in cfg.model_dump().items() if v is not None}
    controller.config.update(updates)
    controller.log_event("config", f"Aktualisiert: {', '.join(f'{k}={v}' for k, v in updates.items())}")
    await controller.broadcast()
    return JSONResponse({"ok": True, "config": controller.config})


@app.post("/api/buzz")
async def api_buzz(mode: str = Query(default="tap", pattern="^(tap|double|triple)$")):
    res = await controller.trigger_buzz(mode=mode, reason="api")
    return JSONResponse(res)


@app.post("/api/test-action")
async def api_test_action(action: str = Query(default="mute_toggle")):
    res = await asyncio.to_thread(run_mac_action, action)
    controller.log_event("test", f"Manueller Test: {action} -> {res}")
    await controller.broadcast()
    return JSONResponse({"ok": True, "result": res})


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket):
    await ws.accept()
    controller.ws_clients.add(ws)
    try:
        await ws.send_text(json.dumps(controller.snapshot()))
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        controller.ws_clients.discard(ws)


if __name__ == "__main__":
    print("\n" + "=" * 58)
    print("  Fitbit Air Mac Controller")
    print("  Dashboard:  http://127.0.0.1:8765/")
    print("  Buzz API:   curl -X POST http://127.0.0.1:8765/api/buzz?mode=double")
    print("=" * 58 + "\n", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=8765, log_level="warning")
