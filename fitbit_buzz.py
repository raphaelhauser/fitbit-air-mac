#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["bleak>=0.22"]
# ///
"""
Safe MacBook -> Google Fitbit Air haptic trigger over local BLE Golden Gate (DTLS 1.2 + CoAP).
Always reads current haptic intensity first, never overrides OFF (1), and verifies restoration.
"""

import argparse
import asyncio
import ctypes
import sys
import time
import uuid as _uuid
from pathlib import Path

from bleak import BleakClient, BleakScanner

TARGET_NAME = "Google Fitbit Air"
GG_TX_UUID = "abbaff01-e56a-484c-b832-8b17cf6cbfe8"
GG_RX_UUID = "abbaff02-e56a-484c-b832-8b17cf6cbfe8"
LIB_PATH = Path(__file__).parent / "build" / "libgg_explorer.dylib"

COAP_POST = 2
COAP_PUT = 3

HAPTIC_QUERY = bytes([10, 1, 1])
SETTING_PREFIX = bytes([10, 4, 10, 2, 8])

TX_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t)
LOG_CB_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p)
INC_CB_TYPE = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.c_uint8, ctypes.c_char_p, ctypes.POINTER(ctypes.c_uint8), ctypes.c_size_t
)


def decode_haptic(data: bytes) -> int:
    if len(data) == 6 and data[:5] == SETTING_PREFIX and data[5] in (1, 2, 3):
        return data[5]
    return 0


def encode_haptic(first: int, second: int = 0) -> bytes:
    assert first in (2, 3)
    out = SETTING_PREFIX + bytes([first])
    if second:
        assert second in (2, 3)
        out += SETTING_PREFIX + bytes([second])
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


async def buzz(mode: str = "double") -> None:
    lib = load_lib()
    loop = asyncio.get_running_loop()

    print(f"Scanning for {TARGET_NAME}...", flush=True)
    dev = await BleakScanner.find_device_by_name(TARGET_NAME, timeout=10.0)
    if not dev:
        print("Google Fitbit Air not found!", file=sys.stderr)
        sys.exit(1)

    tx_queue: asyncio.Queue[bytes] = asyncio.Queue()

    @TX_CB_TYPE
    def on_tx(_ctx, ptr, length):
        loop.call_soon_threadsafe(tx_queue.put_nowait, ctypes.string_at(ptr, length))

    @LOG_CB_TYPE
    def on_log(_ctx, kind_b, msg_b):
        pass

    @INC_CB_TYPE
    def on_incoming(_ctx, method, path_b, ptr, plen):
        pass

    async with BleakClient(dev, timeout=15.0) as client:
        max_pkt = max(20, min(client.mtu_size - 3, 244))
        await client.read_gatt_char("abbafd03-e56a-484c-b832-8b17cf6cbfe8")
        ptr = bytes(await client.read_gatt_char("ac2f0145-8182-4be5-91e0-2992e6b40ebb"))
        if len(ptr) == 16:
            await client.write_gatt_char(str(_uuid.UUID(bytes=ptr)), b"\x00", response=True)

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

        if not lib.gg_explorer_is_connected(ex):
            print("DTLS handshake timed out!", file=sys.stderr)
            tx_task.cancel()
            lib.gg_explorer_destroy(ex)
            sys.exit(1)

        async def coap_req(method: int, path: str, payload: bytes, timeout_ms: int = 2500):
            out_code = ctypes.c_uint8(0)
            out_buf = (ctypes.c_uint8 * 512)()
            out_len = ctypes.c_size_t(0)
            p_arr = (ctypes.c_uint8 * len(payload))(*payload) if payload else None
            st = await asyncio.to_thread(
                lib.gg_explorer_request, ex, method, path.encode("utf-8"),
                p_arr, len(payload), timeout_ms,
                ctypes.byref(out_code), out_buf, 512, ctypes.byref(out_len),
            )
            return st, out_code.value, bytes(out_buf[: min(out_len.value, 512)])

        # 1. Read original intensity
        st, code, raw = await coap_req(COAP_PUT, "/settings", HAPTIC_QUERY)
        orig = decode_haptic(raw) if st == 0 and (code >> 5) == 2 else 0
        names = {1: "OFF", 2: "LOW", 3: "HIGH"}
        print(f"Original haptic intensity: {orig} ({names.get(orig, 'UNKNOWN')})", flush=True)
        if orig not in (2, 3):
            print("Refusing to buzz: haptic setting is OFF or unexpected.", file=sys.stderr)
            lib.gg_explorer_handoff(ex)
            await asyncio.sleep(1.0)
            tx_task.cancel()
            lib.gg_explorer_destroy(ex)
            sys.exit(1)

        alt = 5 - orig
        try:
            if mode == "tap":
                print(f"Sending SINGLE tap ({names[orig]} -> {names[alt]} -> {names[orig]})...", flush=True)
                st, code, _ = await coap_req(COAP_POST, "/settings", encode_haptic(alt, orig))
                print(f"Tap POST reply: status={st}, code={code>>5}.{code&31:02d}", flush=True)
            else:
                print(f"Sending DOUBLE buzz ({names[orig]} -> {names[alt]} [800ms] -> {names[orig]})...", flush=True)
                st1, c1, _ = await coap_req(COAP_POST, "/settings", encode_haptic(alt))
                print(f"  Pulse 1 ({names[alt]}): status={st1}, code={c1>>5}.{c1&31:02d}", flush=True)
                await asyncio.sleep(0.8)
                st2, c2, _ = await coap_req(COAP_POST, "/settings", encode_haptic(orig))
                print(f"  Pulse 2 / Restore ({names[orig]}): status={st2}, code={c2>>5}.{c2&31:02d}", flush=True)
        finally:
            # 2. Verify restored to original
            st, code, raw = await coap_req(COAP_PUT, "/settings", HAPTIC_QUERY)
            final = decode_haptic(raw) if st == 0 and (code >> 5) == 2 else 0
            if final != orig:
                print(f"Restoring explicitly to {names[orig]}...", flush=True)
                await coap_req(COAP_POST, "/settings", encode_haptic(orig))
                st, code, raw = await coap_req(COAP_PUT, "/settings", HAPTIC_QUERY)
                final = decode_haptic(raw) if st == 0 and (code >> 5) == 2 else 0
            print(f"Verified final haptic intensity: {final} ({names.get(final, 'UNKNOWN')})", flush=True)

        lib.gg_explorer_handoff(ex)
        await asyncio.sleep(1.2)
        tx_task.cancel()
        lib.gg_explorer_destroy(ex)
        print("Done! Clean handoff complete.", flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Buzz your Google Fitbit Air directly from macOS")
    ap.add_argument("--mode", choices=["tap", "double"], default="double")
    args = ap.parse_args()
    asyncio.run(buzz(args.mode))
