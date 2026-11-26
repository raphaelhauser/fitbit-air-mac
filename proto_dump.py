#!/usr/bin/env python3
"""Minimal schemaless Protobuf wire-format decoder for inspecting Fitbit Air CoAP payloads."""

import json
import sys
from pathlib import Path


def read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 64:
            raise ValueError("varint too long")
    raise ValueError("truncated varint")


def decode_proto(buf: bytes, depth: int = 0) -> list[dict]:
    if depth > 6:
        return [{"raw_hex": buf.hex()}]
    pos = 0
    fields = []
    while pos < len(buf):
        tag, pos = read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 7
        if field_num == 0:
            raise ValueError("invalid field number 0")
        if wire_type == 0:
            v, pos = read_varint(buf, pos)
            fields.append({"field": field_num, "type": "varint", "value": v})
        elif wire_type == 1:
            if pos + 8 > len(buf):
                raise ValueError("truncated 64-bit")
            raw = buf[pos : pos + 8]
            pos += 8
            fields.append({"field": field_num, "type": "fixed64", "hex": raw.hex()})
        elif wire_type == 2:
            ln, pos = read_varint(buf, pos)
            if pos + ln > len(buf):
                raise ValueError("truncated length-delimited")
            raw = buf[pos : pos + ln]
            pos += ln
            entry: dict = {"field": field_num, "type": "bytes", "len": ln, "hex": raw.hex()}
            try:
                txt = raw.decode("utf-8")
                if txt and all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt):
                    entry["utf8"] = txt
            except UnicodeDecodeError:
                pass
            if ln > 0 and "utf8" not in entry:
                try:
                    sub = decode_proto(raw, depth + 1)
                    if sub:
                        entry["submessage"] = sub
                except Exception:
                    pass
            fields.append(entry)
        elif wire_type == 5:
            if pos + 4 > len(buf):
                raise ValueError("truncated 32-bit")
            raw = buf[pos : pos + 4]
            pos += 4
            fields.append({"field": field_num, "type": "fixed32", "hex": raw.hex()})
        else:
            raise ValueError(f"unsupported wire type {wire_type}")
    return fields


if __name__ == "__main__":
    p = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("coap_discovery.json")
    data = json.loads(p.read_text())
    for item in data.get("results", []):
        resp = item.get("response")
        if resp and resp.get("len", 0) > 0:
            raw = bytes.fromhex(resp["hex"])
            print(f"\n=== {item['method']} {item['path']} ({item.get('coap_code')}) ===")
            try:
                print(json.dumps(decode_proto(raw), indent=2))
            except Exception as e:
                print(f"Not protobuf ({e}): {resp}")
