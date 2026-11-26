#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["bleak>=0.22"]
# ///
"""
Live all-channel monitor for Google Fitbit Air:
- Heart Rate (0x2A37: BPM, contact, RR-intervals)
- Golden Gate Link Status (abbafd01/02)
- Mystery service 4eee1c00 (c01, c04, c05, c06, c07)
- Golden Gate DTLS 1.2 + incoming CoAP events (/events, /eventsSecure, etc.)
"""

import argparse
import asyncio
import ctypes
import json
import struct
import sys
import time
import uuid as _uuid
from datetime import datetime, timezone
from pathlib import Path

from bleak import BleakClient, BleakScanner

from proto_dump import decode_proto

TARGET_NAME = "Google Fitbit Air"
GG_TX_UUID = "abbaff01-e56a-484c-b832-8b17cf6cbfe8"
GG_RX_UUID = "abbaff02-e56a-484c-b832-8b17cf6cbfe8"
LIB_PATH = Path(__file__).parent / "build" / "libgg_explorer.dylib"

EXTRA_NOTIFY = [
    ("HR", "00002a37-0000-1000-8000-00805f9b34fb"),
    ("LinkCfg", "abbafd01-e56a-484c-b832-8b17cf6cbfe8"),
    ("LinkSts", "abbafd02-e56a-484c-b832-8b17cf6cbfe8"),
    ("4eee1c01", "4eee1c01-4133-479b-8663-02c84bdc14be"),
    ("4eee1c04", "4eee1c04-4133-479b-8663-02c84bdc14be"),
    ("4eee1c05", "4eee1c05-4133-479b-8663-02c84bdc14be"),
    ("4eee1c06", "4eee1c06-4133-479b-8663-02c84bdc14be"),
    ("4eee1c07", "4eee1c07-4133-479b-8663-02c84bdc14be"),
]

TX_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
LOG_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p)
INC_CB_TYPE = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.c_uint8, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t
)


def parse_hr(data: bytes) -> dict:
    flags = data[0]
    is16 = bool(flags & 0x01)
    contact_bits = (flags >> 1) & 0x03
    contact = {0: "unsupported", 1: "unsupported", 2: "off_wrist", 3: "on_wrist"}[contact_bits]
    has_energy = bool(flags & 0x08)
    has_rr = bool(flags & 0x10)
    off = 1
    if is16:
        bpm = struct.unpack_from("<H", data, off)[0]
        off += 2
    else:
        bpm = data[off]
        off += 1
    energy = None
    if has_energy and len(data) >= off + 2:
        energy = struct.unpack_from("<H", data, off)[0]
        off += 2
    rr_ms = []
    if has_rr:
        while len(data) >= off + 2:
            raw_rr = struct.unpack_from("<H", data, off)[0]
            rr_ms.append(round(raw_rr * 1000.0 / 1024.0, 1))
            off += 2
    return {"bpm": bpm, "contact": contact, "energy_kj": energy, "rr_ms": rr_ms, "raw": data.hex()}


def decode_events(raw: bytes) -> list[str]:
    out = []
    try:
        fields = decode_proto(raw)
        for f in fields:
            if f["field"] == 1 and f["type"] == "varint":
                v = f["value"]
                try:
                    b = v.to_bytes(4, "big")
                    s = b.decode("ascii") if all(32 <= x < 127 for x in b) else b.hex()
                    out.append(s)
                except Exception:
                    out.append(hex(v))
    except Exception:
        pass
    return out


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
    lib.gg_explorer_handoff.argtypes = [ctypes.c_void_p]
    lib.gg_explorer_handoff.restype = None
    lib.gg_explorer_destroy.argtypes = [ctypes.c_void_p]
    lib.gg_explorer_destroy.restype = None
    return lib


async def run_monitor(duration: float) -> None:
    lib = load_lib()
    loop = asyncio.get_running_loop()

    print(f"Scanning for {TARGET_NAME}...", flush=True)
    dev = await BleakScanner.find_device_by_name(TARGET_NAME, timeout=10.0)
    if not dev:
        print("Google Fitbit Air not found!", file=sys.stderr)
        sys.exit(1)

    events_log: list[dict] = []
    tx_queue: asyncio.Queue[bytes] = asyncio.Queue()
    t0 = time.monotonic()

    @TX_CB_TYPE
    def on_tx(_ctx, ptr, length):
        loop.call_soon_threadsafe(tx_queue.put_nowait, ctypes.string_at(ptr, length))

    @LOG_CB_TYPE
    def on_log(_ctx, kind_b, msg_b):
        kind = kind_b.decode("utf-8", errors="replace")
        msg = msg_b.decode("utf-8", errors="replace")
        dt = round(time.monotonic() - t0, 2)
        if kind in ("gattlink", "tls_psk", "dtls"):
            print(f"[{dt:5.2f}s] [{kind}] {msg}", flush=True)
        events_log.append({"t": dt, "src": kind, "msg": msg})

    @INC_CB_TYPE
    def on_incoming(_ctx, method, path_b, ptr, plen):
        path = path_b.decode("utf-8", errors="replace")
        raw = ctypes.string_at(ptr, plen) if plen > 0 and ptr else b""
        dt = round(time.monotonic() - t0, 2)
        ev_codes = decode_events(raw) if "event" in path.lower() else []
        print(
            f"[{dt:5.2f}s] [COAP BAND->MAC] {method>>5}.{method&31:02d} {path} "
            f"({plen}B) hex={raw.hex()} decoded={ev_codes}",
            flush=True,
        )
        events_log.append({"t": dt, "src": "coap_in", "path": path, "hex": raw.hex(), "codes": ev_codes})

    async with BleakClient(dev, timeout=15.0) as client:
        mtu = client.mtu_size
        max_pkt = max(20, min(mtu - 3, 244))
        print(f"Connected! MTU={mtu}", flush=True)

        # Ensure encrypted link + ConfirmationService
        try:
            await client.read_gatt_char("abbafd03-e56a-484c-b832-8b17cf6cbfe8")
            ptr = bytes(await client.read_gatt_char("ac2f0145-8182-4be5-91e0-2992e6b40ebb"))
            if len(ptr) == 16:
                await client.write_gatt_char(str(_uuid.UUID(bytes=ptr)), b"\x00", response=True)
        except Exception as exc:
            print(f"Init warning: {exc!r}", flush=True)

        # Subscribe to all extra BLE channels
        for label, u in EXTRA_NOTIFY:
            def make_cb(lbl, uuid_str):
                def cb(_sender, data: bytearray):
                    dt = round(time.monotonic() - t0, 2)
                    b = bytes(data)
                    if lbl == "HR":
                        info = parse_hr(b)
                        print(
                            f"[{dt:5.2f}s] [HR] {info['bpm']} BPM | contact={info['contact']} | rr_ms={info['rr_ms']} | raw={info['raw']}",
                            flush=True,
                        )
                        events_log.append({"t": dt, "src": "HR", **info})
                    else:
                        print(f"[{dt:5.2f}s] [BLE {lbl}] ({len(b)}B): {b.hex()}", flush=True)
                        events_log.append({"t": dt, "src": lbl, "hex": b.hex()})
                return cb
            try:
                await client.start_notify(u, make_cb(label, u))
            except Exception as exc:
                print(f"Subscribe {label} failed: {exc!r}", flush=True)

        ex = lib.gg_explorer_create(max_pkt, on_tx, on_log, on_incoming, None)
        if not ex:
            raise RuntimeError("gg_explorer_create failed")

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

        if lib.gg_explorer_is_connected(ex):
            print(f"\n=== LIVE CAPTURE ACTIVE ({duration:.0f}s) — MOVE / DOUBLE-TAP / REMOVE WRIST NOW! ===\n", flush=True)
        else:
            print(f"\n=== BLE-ONLY CAPTURE ACTIVE ({duration:.0f}s, DTLS not connected) ===\n", flush=True)

        await asyncio.sleep(duration)

        print("\nCapture finished. Handing off cleanly...", flush=True)
        lib.gg_explorer_handoff(ex)
        await asyncio.sleep(1.2)
        tx_task.cancel()
        lib.gg_explorer_destroy(ex)

    out_path = Path("live_capture.json")
    out_path.write_text(json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), "events": events_log}, indent=2))
    print(f"Saved {len(events_log)} events to {out_path.resolve()}", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--duration", type=float, default=35.0)
    args = ap.parse_args()
    asyncio.run(run_monitor(args.duration))
