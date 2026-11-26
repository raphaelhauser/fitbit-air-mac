#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["bleak>=0.22"]
# ///
"""
Deep read-only CoAP route & /settings enumerator for Google Fitbit Air (Firmware 67.20001.253.2).
Uses GET-only (plus read-only PUT /settings queries) as a fast ~60ms route oracle:
  - 4.04 = route does not exist
  - 2.05 = exists & readable under BOOTSTRAP
  - 4.01 = exists, requires MD- key
  - 4.05 = exists, requires POST/PUT/DELETE
  - 4.00 / 4.02 / 4.15 / 5.xx = exists, expects payload/options!
"""

import asyncio
import ctypes
import json
import sys
import time
import uuid as _uuid
from datetime import datetime, timezone
from pathlib import Path

from bleak import BleakClient, BleakScanner

TARGET_NAME = "Google Fitbit Air"
GG_TX_UUID = "abbaff01-e56a-484c-b832-8b17cf6cbfe8"
GG_RX_UUID = "abbaff02-e56a-484c-b832-8b17cf6cbfe8"
LIB_PATH = Path(__file__).parent / "build" / "libgg_explorer.dylib"

COAP_GET = 1
COAP_PUT = 3

TX_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
LOG_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p)
INC_CB_TYPE = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.c_uint8, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t
)


def fmt_code(c: int) -> str:
    return f"{c >> 5}.{c & 0x1F:02d}"


def build_wordlist() -> list[str]:
    paths: list[str] = []

    top = [
        "aspen", "sync", "md", "sb", "rpc", "pw", "pw_rpc", "pigweed", "gg", "blast",
        "dlog", "datalog", "megadump", "dump", "coredump", "crash", "trace", "console",
        "shell", "cli", "cmd", "command", "commands", "debug", "diag", "diagnostics",
        "mfg", "factory", "ftm", "test", "selftest", "calib", "calibration", "cal",
        "bench", "lab", "dev", "developer", "eng", "internal", "research", "study",
        "sensor", "sensors", "imu", "acc", "accel", "accelerometer", "gyr", "gyro",
        "gyroscope", "mag", "magnetometer", "baro", "altimeter", "ppg", "ecg", "eda",
        "spo2", "temp", "temperature", "skintemp", "hr", "heartrate", "heart", "pulse",
        "biometrics", "raw", "rawdata", "raw_data", "stream", "streaming", "streams",
        "live", "livedata", "live_data", "realtime", "motion", "gesture", "gestures",
        "tap", "doubletap", "wrist", "orientation", "attitude", "pose", "step", "steps",
        "pedometer", "activity", "activities", "liveactivity", "liveActivity", "exercise",
        "exercises", "workout", "workouts", "sleep", "gps", "cgps", "location",
        "device", "devices", "info", "version", "fw", "firmware", "hw", "hardware",
        "battery", "power", "pm", "sys", "system", "os", "rtos", "mem", "memory",
        "heap", "stack", "tasks", "threads", "stats", "metrics", "counters", "health",
        "status", "state", "mode", "modes", "profile", "user", "account", "pair",
        "pairing", "auth", "key", "keys", "psk", "tls", "cert", "ble", "bt", "bluetooth",
        "gatt", "gattlink", "radio", "rf", "rssi", "link", "conn", "connection",
        "settings", "setting", "config", "configuration", "prefs", "preferences",
        "options", "features", "flags", "featureflags", "capabilities", "caps",
        "alarms", "alarm", "timer", "timers", "clock", "time", "timezone", "tz", "ntp",
        "notifications", "notification", "notif", "alerts", "alert", "haptics", "haptic",
        "vibe", "vibrate", "vibration", "motor", "led", "leds", "light", "display",
        "screen", "ui", "apps", "app", "appsync", "files", "file", "fs", "flash",
        "storage", "db", "records", "record", "events", "event", "eventsSecure",
        "logs", "log", "syslog", "fwupdate", "fwu", "ota", "dfu", "update", "updates",
        "reboot", "reset", "ping", "echo", "hello", "helloworld", "inspect", "resources",
        "routes", "endpoints", "api", "v1", "v2", "v3", "v4", "service", "services",
        "discovery", "core", "blobs", "blob", "bulk", "transfer", "upload", "download",
        "data", "telemetry", "analytics", "vitals", "wellness", "readiness", "recovery",
        "find", "findmy", "buzz", "ring", "tone", "sound", "audio", "mic", "nfc", "pay",
        "wallet", "weather", "music", "media", "call", "calls", "ancs", "ams",
        "switchboard", "mobiledata", "mobile_data", "tracker", "band", "air", "pebble",
        "fitbit", "google", "ghealth", "companion", "host", "hub", "node", "peer",
        "dls", "mls", "sls", "els", "als", "bls", "cls", "fls", "gls", "hls", "ils",
        "session", "sessions", "channel", "channels", "pub", "sub", "subscribe", "observe",
    ]
    for t in top:
        paths.append(f"/{t}")

    sub_map = {
        "aspen": ["info", "status", "config", "sensors", "live", "stream", "debug", "logs", "events", "sync", "capabilities", "version", "state", "data", "dump", "ble", "peers", "devices"],
        "device": ["info", "capabilities", "status", "state", "battery", "sensors", "imu", "accel", "debug", "diag", "logs", "events", "settings", "config", "time", "version", "mfg", "test", "ble", "metrics", "stats", "dump", "coredump", "crash", "info/v2", "identity", "serial", "keys", "mode"],
        "sync": ["request", "status", "state", "info", "data", "start", "stop", "live", "dump", "megadump", "dlog", "records", "files", "blobs", "stream", "capabilities", "config", "ack", "metrics"],
        "exercise": ["status", "state", "live", "info", "capabilities", "config", "types", "data", "metrics", "sensors", "current", "active", "summary", "list", "sessions", "gps", "hr"],
        "sb": ["records", "info", "status", "capabilities", "sync", "events", "streams", "data", "config", "notifications", "alerts", "list", "ack"],
        "settings": ["capabilities", "haptics", "sensors", "gestures", "tap", "hr", "ble", "debug", "all", "goals", "alarms", "notifications", "system", "user", "device"],
        "liveactivity": ["capabilities", "config", "stream", "sensors", "status", "subscribe", "start", "stop", "raw"],
        "md": ["0", "1", "2", "3", "4", "5", "10", "100", "1000", "2000", "3000", "4000", "5000", "6000", "6001", "6002", "6003", "6004", "6010", "7000", "8000", "9000", "a000", "b000", "c000", "d000", "e000", "f000", "ffff", "0001", "0002", "info", "status", "list", "capabilities"],
        "sensor": ["info", "status", "list", "raw", "stream", "imu", "accel", "gyro", "ppg", "hr", "temp", "config", "capabilities", "data", "dump", "live"],
        "sensors": ["info", "status", "list", "raw", "stream", "imu", "accel", "gyro", "ppg", "hr", "temp", "config", "capabilities", "data", "dump", "live"],
        "debug": ["info", "status", "logs", "log", "sensors", "imu", "accel", "dump", "coredump", "crash", "mem", "stats", "metrics", "ble", "tasks", "shell", "cmd", "stream"],
        "diag": ["info", "status", "logs", "sensors", "imu", "accel", "dump", "test", "selftest", "battery", "ble", "raw"],
        "diagnostics": ["info", "status", "logs", "sensors", "imu", "dump", "test", "ble"],
        "datalog": ["info", "status", "list", "dump", "stream", "records", "files"],
        "dlog": ["info", "status", "list", "dump", "stream", "records", "files"],
        "mfg": ["info", "status", "test", "sensors", "imu", "accel", "gyro", "calib", "mode", "dump"],
        "factory": ["info", "status", "test", "sensors", "imu", "accel", "mode"],
        "ble": ["info", "status", "config", "params", "peers", "bonds", "rssi", "debug", "metrics"],
        "hr": ["live", "stream", "status", "config", "raw", "ppg", "share", "sharing"],
        "heartrate": ["live", "stream", "status", "config", "raw", "share"],
        "imu": ["raw", "stream", "status", "config", "calib", "data", "live"],
        "stream": ["imu", "accel", "gyro", "sensor", "sensors", "hr", "ppg", "live", "raw", "status", "list"],
        "logs": ["list", "dump", "status", "crash", "system", "ble", "debug"],
        "files": ["list", "info", "status"],
        "fs": ["list", "ls", "info", "status"],
        "ota": ["status", "info", "version"],
        "fw": ["info", "status", "version"],
        "time": ["info", "status", "zone", "tz"],
        "alarms": ["capabilities", "status", "list"],
        "events": ["status", "list", "capabilities"],
    }
    for prefix, subs in sub_map.items():
        for s in subs:
            paths.append(f"/{prefix}/{s}")

    # Deduplicate preserving order
    seen = set()
    uniq = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            uniq.append(p)
    return uniq


def load_lib() -> ctypes.CDLL:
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


async def main() -> None:
    lib = load_lib()
    loop = asyncio.get_running_loop()
    wordlist = build_wordlist()
    print(f"Prepared {len(wordlist)} read-only CoAP routes to probe.", flush=True)

    dev = await BleakScanner.find_device_by_name(TARGET_NAME, timeout=10.0)
    if not dev:
        print("Google Fitbit Air not found!", file=sys.stderr)
        sys.exit(1)

    tx_queue: asyncio.Queue[bytes] = asyncio.Queue()
    incoming: list[dict] = []

    @TX_CB_TYPE
    def on_tx(_ctx, ptr, length):
        loop.call_soon_threadsafe(tx_queue.put_nowait, ctypes.string_at(ptr, length))

    @LOG_CB_TYPE
    def on_log(_ctx, kind_b, msg_b):
        k = kind_b.decode("utf-8", errors="replace")
        m = msg_b.decode("utf-8", errors="replace")
        if k in ("gattlink", "tls_psk"):
            print(f"  [{k}] {m}", flush=True)

    @INC_CB_TYPE
    def on_incoming(_ctx, method, path_b, ptr, plen):
        p = path_b.decode("utf-8", errors="replace")
        raw = ctypes.string_at(ptr, plen) if plen > 0 and ptr else b""
        incoming.append({"method": fmt_code(method), "path": p, "hex": raw.hex()})

    hits: list[dict] = []
    settings_queries: list[dict] = []

    async with BleakClient(dev, timeout=15.0) as client:
        max_pkt = max(20, min(client.mtu_size - 3, 244))
        await client.read_gatt_char("abbafd03-e56a-484c-b832-8b17cf6cbfe8")
        ptr = bytes(await client.read_gatt_char("ac2f0145-8182-4be5-91e0-2992e6b40ebb"))
        if len(ptr) == 16:
            await client.write_gatt_char(str(_uuid.UUID(bytes=ptr)), b"\x00", response=True)

        ex = lib.gg_explorer_create(max_pkt, on_tx, on_log, on_incoming, None)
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
            lib.gg_explorer_rx(ex, arr, len(data))

        await client.start_notify(GG_RX_UUID, on_rx)
        lib.gg_explorer_start(ex)

        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline and not lib.gg_explorer_is_connected(ex):
            await asyncio.sleep(0.05)

        if not lib.gg_explorer_is_connected(ex):
            print("DTLS handshake failed!", file=sys.stderr)
            tx_task.cancel()
            lib.gg_explorer_destroy(ex)
            sys.exit(1)

        print("DTLS connected! Starting deep GET route scan...", flush=True)
        t_start = time.monotonic()

        async def req(method: int, path: str, payload: bytes = b"", timeout_ms: int = 1200):
            out_code = ctypes.c_uint8(0)
            out_buf = (ctypes.c_uint8 * 4096)()
            out_len = ctypes.c_size_t(0)
            p_arr = (ctypes.c_uint8 * len(payload))(*payload) if payload else None
            st = await asyncio.to_thread(
                lib.gg_explorer_request, ex, method, path.encode("utf-8"),
                p_arr, len(payload), timeout_ms,
                ctypes.byref(out_code), out_buf, 4096, ctypes.byref(out_len),
            )
            raw = bytes(out_buf[: min(out_len.value, 4096)]) if st == 0 else b""
            return st, out_code.value, raw

        # First: query PUT /settings for setting types 1..10 (read-only query!)
        print("\n--- Querying PUT /settings for setting_type 1..10 ---", flush=True)
        for stype in range(1, 11):
            st, code, raw = await req(COAP_PUT, "/settings", bytes([10, 1, stype]), 1500)
            cs = fmt_code(code) if st == 0 else f"err({st})"
            settings_queries.append({"setting_type": stype, "code": cs, "hex": raw.hex()})
            if raw or cs != "2.05":
                print(f"  PUT /settings [type={stype:2d}] => {cs} ({len(raw)}B) {raw.hex()}", flush=True)

        # Second: GET every path in wordlist
        print(f"\n--- Probing {len(wordlist)} GET routes ---", flush=True)
        probed = 0
        for p in wordlist:
            if not lib.gg_explorer_is_connected(ex):
                print(f"Link dropped at route #{probed} ({p})", flush=True)
                break
            st, code, raw = await req(COAP_GET, p, b"", 1200)
            probed += 1
            if st == 0:
                cs = fmt_code(code)
                if cs != "4.04":
                    entry = {"path": p, "code": cs, "len": len(raw), "hex": raw.hex()}
                    hits.append(entry)
                    print(f"  >>> HIT! GET {p:28} => {cs} ({len(raw)}B) {raw[:40].hex()}", flush=True)
            else:
                entry = {"path": p, "code": f"err({st})", "len": 0, "hex": ""}
                hits.append(entry)
                print(f"  !!! ERR  GET {p:28} => err({st})", flush=True)
            if probed % 100 == 0:
                print(f"  ... {probed}/{len(wordlist)} probed ({time.monotonic() - t_start:.1f}s) ...", flush=True)

        print(f"\nProbed {probed}/{len(wordlist)} routes in {time.monotonic() - t_start:.1f}s. Total non-4.04 hits: {len(hits)}", flush=True)
        lib.gg_explorer_handoff(ex)
        await asyncio.sleep(1.0)
        tx_task.cancel()
        lib.gg_explorer_destroy(ex)

    out = Path("coap_deep_scan.json")
    out.write_text(json.dumps({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "probed_count": probed,
        "settings_queries": settings_queries,
        "hits": hits,
        "incoming": incoming,
    }, indent=2))
    print(f"Saved report to {out.resolve()}", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
