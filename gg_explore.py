#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["bleak>=0.22"]
# ///
"""
macOS Golden Gate CoAP Explorer for Google Fitbit Air (GW9C8).
100% read-only discovery: connects via BLE Gattlink -> DTLS 1.2 PSK -> CoAP,
logs incoming band requests, and probes safe GET (plus PUT /settings query) endpoints.
"""

import argparse
import asyncio
import ctypes
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from bleak import BleakClient, BleakScanner

TARGET_NAME = "Google Fitbit Air"
GG_TX_UUID = "abbaff01-e56a-484c-b832-8b17cf6cbfe8"
GG_RX_UUID = "abbaff02-e56a-484c-b832-8b17cf6cbfe8"

LIB_PATH = Path(__file__).parent / "build" / "libgg_explorer.dylib"

COAP_GET = 1
COAP_POST = 2
COAP_PUT = 3
COAP_DELETE = 4

TX_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
LOG_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p)
INC_CB_TYPE = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.c_uint8, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t
)


def fmt_coap_code(code: int) -> str:
    return f"{code >> 5}.{code & 0x1F:02d}"


def decode_preview(raw: bytes) -> dict:
    out = {"len": len(raw), "hex": raw.hex()}
    try:
        txt = raw.decode("utf-8")
        if txt and sum(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt) / len(txt) > 0.85:
            out["text"] = txt
    except UnicodeDecodeError:
        pass
    # Extract printable ASCII runs >= 3 chars (helpful for protobuf strings)
    runs = []
    cur = []
    for b in raw:
        if 32 <= b < 127:
            cur.append(chr(b))
        else:
            if len(cur) >= 3:
                runs.append("".join(cur))
            cur = []
    if len(cur) >= 3:
        runs.append("".join(cur))
    if runs:
        out["ascii_strings"] = runs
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
    lib.gg_explorer_request.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint8,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.gg_explorer_request.restype = ctypes.c_int
    lib.gg_explorer_handoff.argtypes = [ctypes.c_void_p]
    lib.gg_explorer_handoff.restype = None
    lib.gg_explorer_destroy.argtypes = [ctypes.c_void_p]
    lib.gg_explorer_destroy.restype = None
    return lib


KNOWN_PROBES = [
    ("GET", "/.well-known/core", b""),
    ("GET", "/device/info", b""),
    ("GET", "/liveactivity", b""),
    ("GET", "/settings/capabilities", b""),
    ("PUT", "/settings", bytes([10, 1, 1])),  # read-only query for haptic setting
    ("GET", "/alarms", b""),
]

EXTENDED_GET_PROBES = [
    "/sensors",
    "/sensor",
    "/imu",
    "/accel",
    "/accelerometer",
    "/gyro",
    "/gyroscope",
    "/motion",
    "/gesture",
    "/gestures",
    "/tap",
    "/events",
    "/eventsSecure",
    "/diagnostics",
    "/diagnostic",
    "/debug",
    "/status",
    "/telemetry",
    "/logs",
    "/log",
    "/metrics",
    "/info",
    "/version",
    "/battery",
    "/health",
    "/heartrate",
    "/hr",
    "/ppg",
    "/spo2",
    "/temp",
    "/temperature",
    "/stream",
    "/live",
    "/realtime",
    "/activity",
    "/steps",
    "/sleep",
    "/workout",
    "/exercise",
    "/test",
    "/factory",
    "/calibration",
    "/config",
    "/capabilities",
    "/settings",
    "/time",
    "/sync",
    "/ble",
    "/radio",
    "/haptics",
    "/led",
    "/firmware",
    "/ota",
    "/crash",
    "/coredump",
    "/md",
    "/sb",
    "/sb/records",
    "/device",
    "/device/capabilities",
    "/device/status",
    "/device/sensors",
    "/device/debug",
    "/device/logs",
    "/system",
    "/system/info",
    "/system/status",
]


async def run_explorer(probe_extended: bool, listen_secs: float, handshake_timeout: float) -> None:
    lib = load_lib()
    loop = asyncio.get_running_loop()

    print(f"Scanning for {TARGET_NAME}...", flush=True)
    dev = await BleakScanner.find_device_by_name(TARGET_NAME, timeout=10.0)
    if not dev:
        print("Google Fitbit Air not found! Make sure 'Share heart rate' is ON.", file=sys.stderr)
        sys.exit(1)

    print(f"Found {dev.name} ({dev.address}), connecting...", flush=True)

    tx_queue: asyncio.Queue[bytes] = asyncio.Queue()
    logs: list[dict] = []
    incoming_reqs: list[dict] = []
    t0 = time.monotonic()

    @TX_CB_TYPE
    def on_tx(_ctx, data_ptr, length):
        pkt = ctypes.string_at(data_ptr, length)
        loop.call_soon_threadsafe(tx_queue.put_nowait, pkt)

    @LOG_CB_TYPE
    def on_log(_ctx, kind_b, msg_b):
        kind = kind_b.decode("utf-8", errors="replace")
        msg = msg_b.decode("utf-8", errors="replace")
        dt = time.monotonic() - t0
        entry = {"t": round(dt, 3), "kind": kind, "msg": msg}
        logs.append(entry)
        print(f"[{dt:5.2f}s] [{kind}] {msg}", flush=True)

    @INC_CB_TYPE
    def on_incoming(_ctx, method, path_b, payload_ptr, plen):
        path = path_b.decode("utf-8", errors="replace")
        raw = ctypes.string_at(payload_ptr, plen) if plen > 0 and payload_ptr else b""
        dt = time.monotonic() - t0
        entry = {
            "t": round(dt, 3),
            "method": fmt_coap_code(method),
            "path": path,
            "payload": decode_preview(raw),
        }
        incoming_reqs.append(entry)
        print(f"[{dt:5.2f}s] [BAND->MAC] {entry['method']} {path} ({plen}B): {raw.hex()}", flush=True)

    results: list[dict] = []
    ex = None
    tx_task = None

    async with BleakClient(dev, timeout=15.0) as client:
        mtu = client.mtu_size
        max_pkt = max(20, min(mtu - 3, 244))
        print(f"Connected! MTU={mtu}, Gattlink max_packet_size={max_pkt}", flush=True)

        ex = lib.gg_explorer_create(max_pkt, on_tx, on_log, on_incoming, None)
        if not ex:
            raise RuntimeError("gg_explorer_create failed")

        async def tx_worker():
            while True:
                pkt = await tx_queue.get()
                dt = time.monotonic() - t0
                print(f"[{dt:5.2f}s] [BLE TX -> abbaff01] ({len(pkt)}B): {pkt.hex()}", flush=True)
                try:
                    await client.write_gatt_char(GG_TX_UUID, pkt, response=False)
                except Exception as exc:
                    print(f"[tx error] {exc!r}", flush=True)
                    break

        tx_task = asyncio.create_task(tx_worker())

        def on_rx(_sender, data: bytearray):
            dt = time.monotonic() - t0
            print(f"[{dt:5.2f}s] [BLE RX <- abbaff02] ({len(data)}B): {bytes(data).hex()}", flush=True)
            arr = (ctypes.c_uint8 * len(data)).from_buffer(data)
            lib.gg_explorer_rx(ex, arr, len(data))

        # Trigger BLE link encryption via Golden Gate BondSecure characteristic (abbafd03)
        try:
            st0 = bytes(await client.read_gatt_char("abbafd02-e56a-484c-b832-8b17cf6cbfe8"))
            print(f"LinkStatus before BondSecure: {st0.hex()}", flush=True)
            bs = bytes(await client.read_gatt_char("abbafd03-e56a-484c-b832-8b17cf6cbfe8"))
            print(f"BondSecure (abbafd03) read OK: {bs.hex()}", flush=True)
            st1 = bytes(await client.read_gatt_char("abbafd02-e56a-484c-b832-8b17cf6cbfe8"))
            print(f"LinkStatus after BondSecure:  {st1.hex()}", flush=True)
        except Exception as exc:
            print(f"BondSecure/LinkStatus check note: {exc!r}", flush=True)

        # Standard Golden Gate Hub GattDatabaseConfirmationService (ac2f0045 -> read ac2f0145 -> write 0x00)
        try:
            ptr_bytes = bytes(await client.read_gatt_char("ac2f0145-8182-4be5-91e0-2992e6b40ebb"))
            if len(ptr_bytes) == 16:
                import uuid as _uuid
                eph_uuid = str(_uuid.UUID(bytes=ptr_bytes))
                print(f"ConfirmationService ephemeral UUID: {eph_uuid}, writing 0x00...", flush=True)
                await client.write_gatt_char(eph_uuid, b"\x00", response=True)
                print("ConfirmationService write 0x00 OK!", flush=True)
        except Exception as exc:
            print(f"ConfirmationService note: {exc!r}", flush=True)

        await client.start_notify(GG_RX_UUID, on_rx)
        print("Subscribed to abbaff02 (Gattlink RX). Starting Golden Gate stack...", flush=True)

        rc = lib.gg_explorer_start(ex)
        if rc != 0:
            raise RuntimeError(f"gg_explorer_start returned {rc}")

        # Wait for DTLS handshake
        deadline = time.monotonic() + handshake_timeout
        connected = False
        while time.monotonic() < deadline:
            if lib.gg_explorer_is_connected(ex):
                connected = True
                break
            await asyncio.sleep(0.05)

        if not connected:
            print(f"\nDTLS handshake did NOT complete within {handshake_timeout:.1f}s.", flush=True)
        else:
            print(f"\n=== DTLS 1.2 SESSION ESTABLISHED in {time.monotonic() - t0:.2f}s! ===\n", flush=True)
            await asyncio.sleep(0.3)

            async def do_req(method_str: str, path: str, payload: bytes = b"", timeout_ms: int = 2000):
                m_map = {"GET": COAP_GET, "POST": COAP_POST, "PUT": COAP_PUT, "DELETE": COAP_DELETE}
                method_num = m_map[method_str]
                out_code = ctypes.c_uint8(0)
                out_buf = (ctypes.c_uint8 * 4096)()
                out_len = ctypes.c_size_t(0)
                p_arr = (ctypes.c_uint8 * len(payload))(*payload) if payload else None

                status = await asyncio.to_thread(
                    lib.gg_explorer_request,
                    ex,
                    method_num,
                    path.encode("utf-8"),
                    p_arr,
                    len(payload),
                    timeout_ms,
                    ctypes.byref(out_code),
                    out_buf,
                    4096,
                    ctypes.byref(out_len),
                )
                rec = {"method": method_str, "path": path, "status": status}
                if status == 0:
                    code_str = fmt_coap_code(out_code.value)
                    raw = bytes(out_buf[: min(out_len.value, 4096)])
                    rec["coap_code"] = code_str
                    rec["response"] = decode_preview(raw)
                    interesting = not code_str.startswith("4.04")
                    mark = ">>> HIT!" if interesting else "   "
                    print(
                        f"{mark} {method_str:4} {path:24} => {code_str} ({out_len.value}B) "
                        f"{raw[:48].hex()}{'...' if len(raw) > 48 else ''}",
                        flush=True,
                    )
                    if interesting and rec["response"].get("ascii_strings"):
                        print(f"        strings: {rec['response']['ascii_strings']}", flush=True)
                else:
                    rec["error"] = "timeout" if status == -2 else f"err({status})"
                    print(f"    {method_str:4} {path:24} => {rec['error']}", flush=True)
                results.append(rec)
                return rec

            print("--- Probing known CoAP routes (read-only) ---", flush=True)
            for m, p, pl in KNOWN_PROBES:
                if not lib.gg_explorer_is_connected(ex):
                    print("DTLS link dropped during probing!", flush=True)
                    break
                await do_req(m, p, pl, timeout_ms=2500)

            if probe_extended and lib.gg_explorer_is_connected(ex):
                print("\n--- Probing extended GET-only candidate routes ---", flush=True)
                for p in EXTENDED_GET_PROBES:
                    if not lib.gg_explorer_is_connected(ex):
                        print("DTLS link dropped during extended probing!", flush=True)
                        break
                    await do_req("GET", p, b"", timeout_ms=1500)

            if listen_secs > 0 and lib.gg_explorer_is_connected(ex):
                print(f"\n--- Listening passively for incoming band events ({listen_secs:.0f}s) ---", flush=True)
                await asyncio.sleep(listen_secs)

        # Clean handoff back to Google Health
        print("\nInitiating clean handoff back to Google Health...", flush=True)
        lib.gg_explorer_handoff(ex)
        await asyncio.sleep(1.5)

        if tx_task:
            tx_task.cancel()
        lib.gg_explorer_destroy(ex)

    out_path = Path("coap_discovery.json")
    out_path.write_text(
        json.dumps(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "logs": logs,
                "incoming_requests": incoming_reqs,
                "results": results,
            },
            indent=2,
        )
    )
    print(f"\nSaved full CoAP discovery report to {out_path.resolve()}", flush=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Fitbit Air macOS Golden Gate CoAP Explorer")
    parser.add_argument("--no-extended", action="store_true", help="Skip extended GET route probing")
    parser.add_argument("--listen", type=float, default=3.0, help="Seconds to listen for incoming band events")
    parser.add_argument("--handshake-timeout", type=float, default=12.0, help="Handshake timeout in seconds")
    args = parser.parse_args()
    asyncio.run(run_explorer(not args.no_extended, args.listen, args.handshake_timeout))


if __name__ == "__main__":
    main()
