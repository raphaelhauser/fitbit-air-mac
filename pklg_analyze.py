#!/usr/bin/env python3
"""
Pure-Python Apple PacketLogger (.pklg / sysdiagnose_*.tar.gz) BLE ATT Analyzer.
Specifically maps ATT handles against gatt_dump.json and highlights any traffic
to the undocumented 4eee1c00-4133-479b-8663-02c84bdc14be service (handles 112..131).

Usage:
    python3 pklg_analyze.py /path/to/sysdiagnose_*.tar.gz
    python3 pklg_analyze.py /path/to/bluetoothd-hci-latest.pklg
"""

import json
import struct
import sys
import tarfile
from collections import Counter
from pathlib import Path

ATT_OPCODES = {
    0x01: "ERR_RSP",
    0x02: "MTU_REQ",
    0x03: "MTU_RSP",
    0x08: "READ_BY_TYPE_REQ",
    0x09: "READ_BY_TYPE_RSP",
    0x0A: "READ_REQ",
    0x0B: "READ_RSP",
    0x10: "READ_BY_GRP_REQ",
    0x11: "READ_BY_GRP_RSP",
    0x12: "WRITE_REQ",
    0x13: "WRITE_RSP",
    0x1B: "HANDLE_VAL_NTF",
    0x1D: "HANDLE_VAL_IND",
    0x1E: "HANDLE_VAL_CFM",
    0x52: "WRITE_CMD",
}


def load_handle_map() -> dict[int, str]:
    p = Path(__file__).parent / "gatt_dump.json"
    hmap: dict[int, str] = {}
    if not p.exists():
        return hmap
    d = json.loads(p.read_text())
    for svc in d.get("services", []):
        suuid = svc["uuid"][:8]
        hmap[svc["handle"]] = f"SVC:{suuid}"
        for ch in svc.get("characteristics", []):
            cuuid = ch["uuid"][:8]
            # BLE characteristic value handle is usually decl_handle + 1 (bleak reports value handle or decl handle)
            hmap[ch["handle"]] = f"{suuid}/{cuuid}"
            hmap[ch["handle"] + 1] = f"{suuid}/{cuuid}(val)"
            for desc in ch.get("descriptors", []):
                hmap[desc["handle"]] = f"{suuid}/{cuuid}/desc:{desc['uuid'][:8]}"
    return hmap


def read_pklg_bytes(path: Path) -> bytes:
    if path.suffix in (".gz", ".tgz") or path.name.endswith(".tar.gz"):
        with tarfile.open(path, "r:*") as tf:
            for m in tf.getmembers():
                if m.name.endswith("bluetoothd-hci-latest.pklg") or m.name.endswith(".pklg"):
                    print(f"Found inside archive: {m.name} ({m.size:,} bytes)")
                    f = tf.extractfile(m)
                    if f:
                        return f.read()
        raise FileNotFoundError("No .pklg file found inside archive")
    return path.read_bytes()


def parse_pklg(raw: bytes, hmap: dict[int, str]) -> None:
    pos = 0
    total_records = 0
    att_by_conn_handle: Counter[tuple[int, int, str]] = Counter()
    mystery_events: list[str] = []
    uuid_mentions: list[str] = []

    # Target bytes for 4eee1c00-4133-479b-8663-02c84bdc14be (little-endian in BLE ATT!)
    uuid_le = bytes.fromhex("be14dc4bc80263869b473341001cee4e")
    uuid_base_le = bytes.fromhex("be14dc4bc80263869b473341")

    n = len(raw)
    while pos + 13 <= n:
        rec_len = struct.unpack_from(">I", raw, pos)[0]
        if rec_len < 9 or pos + 4 + rec_len > n:
            break
        ts_sec, ts_usec, pkt_type = struct.unpack_from(">IIB", raw, pos + 4)
        payload = raw[pos + 13 : pos + 4 + rec_len]
        pos += 4 + rec_len
        total_records += 1

        # pkt_type: 0x02 = ACL TX (host->ctrl), 0x03 = ACL RX (ctrl->host)
        if pkt_type not in (0x02, 0x03) or len(payload) < 9:
            continue
        direction = "TX" if pkt_type == 0x02 else "RX"
        acl_hdr, acl_len = struct.unpack_from("<HH", payload, 0)
        conn_handle = acl_hdr & 0x0FFF
        pb_flag = (acl_hdr >> 12) & 0x03
        if pb_flag == 1:  # continuation fragment
            continue
        l2cap_len, cid = struct.unpack_from("<HH", payload, 4)
        if cid != 0x0004:  # ATT channel
            continue
        att = payload[8 : 8 + l2cap_len]
        if not att:
            continue

        if uuid_base_le in att:
            uuid_mentions.append(f"[{direction} conn=0x{conn_handle:04x}] op=0x{att[0]:02x} raw={att.hex()}")

        op = att[0]
        op_name = ATT_OPCODES.get(op, f"OP_0x{op:02x}")
        if op in (0x0A, 0x12, 0x52, 0x1B, 0x1D) and len(att) >= 3:
            attr_handle = struct.unpack_from("<H", att, 1)[0]
            val = att[3:]
            att_by_conn_handle[(conn_handle, attr_handle, f"{direction}:{op_name}")] += 1

            # Flag anything in the 4eee1c00 range (handles 112..135) or matching mapped name
            label = hmap.get(attr_handle, "")
            if (110 <= attr_handle <= 140) or "4eee" in label:
                mystery_events.append(
                    f"[{direction} conn=0x{conn_handle:04x}] handle={attr_handle} (0x{attr_handle:04x}) "
                    f"{label} {op_name} ({len(val)}B): {val[:64].hex()}"
                )

    print(f"\nParsed {total_records:,} HCI records.")
    print(f"\n=== 4eee1c00 UUID DISCOVERY MENTIONS ({len(uuid_mentions)}) ===")
    for m in uuid_mentions[:20]:
        print(" ", m)

    print(f"\n=== TRAFFIC TO MYSTERY SERVICE 4eee1c00 (handles 110..140): {len(mystery_events)} packets ===")
    for ev in mystery_events[:80]:
        print(" ", ev)

    print("\n=== TOP ATT HANDLES ACROSS CAPTURE ===")
    for (ch, ah, dir_op), cnt in att_by_conn_handle.most_common(30):
        lbl = hmap.get(ah, "")
        print(f"  conn=0x{ch:04x} handle={ah:4d} (0x{ah:04x}) {dir_op:18} count={cnt:5d}  {lbl}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 pklg_analyze.py <sysdiagnose.tar.gz | bluetoothd-hci-latest.pklg>")
        sys.exit(1)
    raw = read_pklg_bytes(Path(sys.argv[1]))
    parse_pklg(raw, load_handle_map())
