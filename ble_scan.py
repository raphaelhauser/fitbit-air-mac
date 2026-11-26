#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["bleak>=0.22"]
# ///
"""
BLE Scanner & Read-Only GATT Dumper for Google Fitbit Air (GW9C8).

Usage:
    uv run ble_scan.py                  # Scan for nearby BLE devices, highlighting Fitbit Air
    uv run ble_scan.py --auto           # Auto-connect to detected Fitbit Air and dump GATT table
    uv run ble_scan.py --inspect <UUID> # Connect to specific macOS BLE UUID and dump GATT table
"""

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from bleak import BleakClient, BleakScanner

FITBIT_KEYWORDS = ("fitbit", "gw9c8")
EXCLUDE_KEYWORDS = ("airpods", "macbook", "ipad", "airtag")
FITBIT_SERVICE_UUIDS = {
    "0000fd62-0000-1000-8000-00805f9b34fb",  # Fitbit SIG 16-bit UUID 0xFD62
    "abbaff00-e56a-484c-b832-8b17cf6cbfe8",  # Golden Gate / Tracker service
    "0000180d-0000-1000-8000-00805f9b34fb",  # Standard Heart Rate Service
}
FITBIT_COMPANY_IDS = {0x022F, 0x00E0}  # Fitbit Inc., Google LLC


def is_fitbit_candidate(name: str | None, adv) -> tuple[bool, list[str]]:
    reasons: list[str] = []
    lname = (name or "").lower()
    if any(ex in lname for ex in EXCLUDE_KEYWORDS):
        return False, []
    if any(k in lname for k in FITBIT_KEYWORDS) or lname.strip() == "air":
        reasons.append(f"name={name!r}")

    svc_uuids = {u.lower() for u in (adv.service_uuids or [])}
    matched_svcs = svc_uuids & FITBIT_SERVICE_UUIDS
    if matched_svcs:
        reasons.append(f"service={','.join(sorted(matched_svcs))}")

    for cid in (adv.manufacturer_data or {}):
        if cid in FITBIT_COMPANY_IDS:
            reasons.append(f"mfg=0x{cid:04x}")

    for svc_key in (adv.service_data or {}):
        if svc_key.lower() in FITBIT_SERVICE_UUIDS or "fd62" in svc_key.lower():
            reasons.append(f"svc_data={svc_key}")

    return bool(reasons), reasons


async def scan_devices(timeout: float = 8.0) -> dict:
    print(f"Scanning BLE for {timeout:.1f}s...", flush=True)
    discovered = await BleakScanner.discover(timeout=timeout, return_adv=True)

    candidates = []
    others = []

    for addr, (dev, adv) in discovered.items():
        name = dev.name or adv.local_name or ""
        is_cand, reasons = is_fitbit_candidate(name, adv)
        entry = {
            "address": addr,
            "name": name,
            "rssi": adv.rssi,
            "service_uuids": list(adv.service_uuids or []),
            "manufacturer_data": {
                f"0x{k:04x}": v.hex() for k, v in (adv.manufacturer_data or {}).items()
            },
            "service_data": {
                k: v.hex() for k, v in (adv.service_data or {}).items()
            },
            "tx_power": adv.tx_power,
            "reasons": reasons,
        }
        if is_cand:
            candidates.append(entry)
        else:
            others.append(entry)

    candidates.sort(key=lambda x: x["rssi"] if x["rssi"] is not None else -999, reverse=True)
    others.sort(key=lambda x: x["rssi"] if x["rssi"] is not None else -999, reverse=True)

    print("\n=== FITBIT / GOOGLE CANDIDATES ===")
    if not candidates:
        print("  (none found)")
    for c in candidates:
        print(
            f"  [MATCH] {c['address']} | name={c['name']!r} | RSSI={c['rssi']} dBm"
            f" | reasons={', '.join(c['reasons'])}"
        )
        if c["service_uuids"]:
            print(f"          services: {c['service_uuids']}")
        if c["service_data"]:
            print(f"          service_data: {c['service_data']}")
        if c["manufacturer_data"]:
            print(f"          mfg_data: {c['manufacturer_data']}")

    print(f"\n=== NEAREST OTHER BLE DEVICES (top 12 of {len(others)}) ===")
    for o in others[:12]:
        print(
            f"  {o['address']} | name={o['name']!r:24} | RSSI={str(o['rssi']):>4} dBm"
            f" | svcs={o['service_uuids']}"
        )

    out_path = Path("ble_scan_results.json")
    out_path.write_text(
        json.dumps(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "candidates": candidates,
                "others_top20": others[:20],
            },
            indent=2,
        )
    )
    print(f"\nSaved scan snapshot to {out_path.resolve()}")
    return {"candidates": candidates, "others": others}


def format_value(raw: bytes) -> dict:
    info = {"hex": raw.hex(), "len": len(raw)}
    try:
        text = raw.decode("utf-8")
        if text and all(32 <= ord(ch) < 127 or ch in "\r\n\t" for ch in text):
            info["utf8"] = text
    except UnicodeDecodeError:
        pass
    if len(raw) == 1:
        info["uint8"] = raw[0]
    elif len(raw) == 2:
        info["uint16_le"] = int.from_bytes(raw, "little")
    elif len(raw) == 4:
        info["uint32_le"] = int.from_bytes(raw, "little")
    return info


async def inspect_device(address: str, timeout: float = 15.0) -> None:
    print(f"\nConnecting (read-only) to {address}...", flush=True)
    async with BleakClient(address, timeout=timeout) as client:
        print(f"Connected! MTU={getattr(client, 'mtu_size', 'unknown')}")
        dump = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "address": address,
            "mtu": getattr(client, "mtu_size", None),
            "services": [],
        }

        for svc in client.services:
            svc_entry = {
                "uuid": svc.uuid,
                "handle": svc.handle,
                "description": svc.description,
                "characteristics": [],
            }
            print(f"\nService {svc.uuid} ({svc.description}) [handle={svc.handle}]")
            for char in svc.characteristics:
                props = list(char.properties)
                char_entry = {
                    "uuid": char.uuid,
                    "handle": char.handle,
                    "description": char.description,
                    "properties": props,
                    "value": None,
                    "descriptors": [],
                }
                val_str = ""
                if "read" in props:
                    try:
                        raw = await asyncio.wait_for(client.read_gatt_char(char.uuid), timeout=2.0)
                        char_entry["value"] = format_value(bytes(raw))
                        val_str = f" => {char_entry['value']}"
                    except Exception as exc:
                        char_entry["read_error"] = repr(exc)
                        val_str = f" => [read err: {exc!r}]"

                print(
                    f"  Char {char.uuid} ({char.description}) "
                    f"[handle={char.handle}] props={props}{val_str}",
                    flush=True,
                )

                for desc in char.descriptors:
                    desc_entry = {
                        "uuid": desc.uuid,
                        "handle": desc.handle,
                        "description": desc.description,
                    }
                    try:
                        draw = await asyncio.wait_for(client.read_gatt_descriptor(desc.handle), timeout=1.5)
                        desc_entry["value"] = format_value(bytes(draw))
                    except Exception as exc:
                        desc_entry["read_error"] = repr(exc)
                    char_entry["descriptors"].append(desc_entry)
                    print(
                        f"    Desc {desc.uuid} [handle={desc.handle}] => {desc_entry.get('value') or desc_entry.get('read_error')}",
                        flush=True,
                    )

                svc_entry["characteristics"].append(char_entry)
            dump["services"].append(svc_entry)

        out_path = Path("gatt_dump.json")
        out_path.write_text(json.dumps(dump, indent=2))
        print(f"\nSaved full GATT dump ({len(dump['services'])} services) to {out_path.resolve()}")


async def watch_for_fitbit(timeout: float = 45.0, auto_inspect: bool = True) -> None:
    print(f"Watching for Fitbit Air BLE advertisements (up to {timeout:.0f}s)...", flush=True)
    found_event = asyncio.Event()
    found_target: dict = {}
    seen: set[str] = set()

    def callback(device, adv):
        addr = device.address
        name = device.name or adv.local_name or ""
        is_cand, reasons = is_fitbit_candidate(name, adv)
        is_strong = any(
            k in r.lower()
            for r in reasons
            for k in ("fitbit", "gw9c8", "fd62", "abbaff00", "180d", "0x022f")
        ) or name.strip().lower() == "air"
        if addr not in seen:
            seen.add(addr)
            tag = "[FITBIT!]" if is_strong else ("[google]" if is_cand else "[other]")
            mfg = {f"0x{k:04x}": v.hex() for k, v in (adv.manufacturer_data or {}).items()}
            print(
                f"  {tag} {addr} | name={name!r} | RSSI={adv.rssi} dBm | svcs={adv.service_uuids} | mfg={mfg} | reasons={reasons}",
                flush=True,
            )
        if is_strong and not found_event.is_set():
            found_target["address"] = addr
            found_target["name"] = name
            found_target["reasons"] = reasons
            found_event.set()

    async with BleakScanner(detection_callback=callback):
        try:
            await asyncio.wait_for(found_event.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            print("\nTimeout reached — no Fitbit Air advertisement seen.", flush=True)
            return

    print(f"\nDetected Fitbit Air: {found_target}", flush=True)
    if auto_inspect:
        await inspect_device(found_target["address"])


async def main() -> None:
    parser = argparse.ArgumentParser(description="Fitbit Air BLE Scanner & GATT Dumper")
    parser.add_argument("--timeout", type=float, default=8.0, help="Scan duration in seconds")
    parser.add_argument("--inspect", type=str, default=None, help="Specific BLE address/UUID to inspect")
    parser.add_argument("--auto", action="store_true", help="Auto-inspect strongest Fitbit Air candidate")
    parser.add_argument("--watch", action="store_true", help="Watch live for Fitbit Air advertisement and inspect immediately")
    args = parser.parse_args()

    if args.inspect:
        await inspect_device(args.inspect)
        return

    if args.watch:
        await watch_for_fitbit(timeout=args.timeout, auto_inspect=True)
        return

    res = await scan_devices(timeout=args.timeout)
    if args.auto:
        cands = res["candidates"]
        # Prefer explicit Fitbit/Air/FD62/ABBAFF00 matches over generic Google LLC mfg data
        strong = [
            c for c in cands
            if any("fitbit" in r.lower() or "air" in r.lower() or "fd62" in r.lower() or "abbaff00" in r.lower() for r in c["reasons"])
        ]
        target = (strong or cands)[0] if (strong or cands) else None
        if not target:
            print("\nNo Fitbit Air candidate found to inspect.", file=sys.stderr)
            sys.exit(1)
        await inspect_device(target["address"])


if __name__ == "__main__":
    asyncio.run(main())
