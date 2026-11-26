#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["bleak>=0.22"]
# ///
"""
Read-only BLE notification listener for Google Fitbit Air.
Subscribes to notify/indicate characteristics without writing any commands.
"""

import asyncio
import struct
import time
from bleak import BleakClient, BleakScanner

TARGET_NAME = "Google Fitbit Air"
WATCH_UUIDS = [
    ("HR (0x2A37)", "00002a37-0000-1000-8000-00805f9b34fb"),
    ("GG LinkStatus1 (abbafd01)", "abbafd01-e56a-484c-b832-8b17cf6cbfe8"),
    ("GG LinkStatus2 (abbafd02)", "abbafd02-e56a-484c-b832-8b17cf6cbfe8"),
    ("GG Gattlink RX (abbaff02)", "abbaff02-e56a-484c-b832-8b17cf6cbfe8"),
    ("4eee1c01", "4eee1c01-4133-479b-8663-02c84bdc14be"),
    ("4eee1c04", "4eee1c04-4133-479b-8663-02c84bdc14be"),
    ("4eee1c05", "4eee1c05-4133-479b-8663-02c84bdc14be"),
    ("4eee1c06", "4eee1c06-4133-479b-8663-02c84bdc14be"),
    ("4eee1c07", "4eee1c07-4133-479b-8663-02c84bdc14be"),
]


def parse_hr(data: bytearray) -> str:
    flags = data[0]
    bpm = struct.unpack_from("<H", data, 1)[0] if (flags & 1) else data[1]
    contact = (flags >> 1) & 3
    return f"BPM={bpm} contact={contact} raw={bytes(data).hex()}"


async def main() -> None:
    print("Scanning for Google Fitbit Air...", flush=True)
    dev = await BleakScanner.find_device_by_name(TARGET_NAME, timeout=8.0)
    if not dev:
        print("Not found by name!")
        return
    print(f"Found {dev.name} ({dev.address}), connecting...", flush=True)
    t0 = time.monotonic()
    async with BleakClient(dev, timeout=12.0) as client:
        print(f"Connected! MTU={client.mtu_size}", flush=True)
        for label, uuid in WATCH_UUIDS:
            def make_cb(lbl, u):
                def cb(_sender, data: bytearray):
                    dt = time.monotonic() - t0
                    if u.startswith("00002a37"):
                        print(f"[{dt:5.2f}s] {lbl}: {parse_hr(data)}", flush=True)
                    else:
                        print(f"[{dt:5.2f}s] {lbl} ({len(data)}B): {bytes(data).hex()}", flush=True)
                return cb
            try:
                await asyncio.wait_for(client.start_notify(uuid, make_cb(label, uuid)), timeout=2.0)
                print(f"  Subscribed: {label}", flush=True)
            except Exception as exc:
                print(f"  Failed {label}: {exc!r}", flush=True)

        print("Listening for 8 seconds...", flush=True)
        await asyncio.sleep(8.0)
        print("Done listening.", flush=True)


if __name__ == "__main__":
    asyncio.run(main())
