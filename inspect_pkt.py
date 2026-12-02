#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Validate a PKT 3.1 capture and summarize its raw messages."""

import argparse
from collections import Counter
from datetime import datetime, timezone
import json
from pathlib import Path
import struct
import sys

MAX_PAYLOAD = 16 * 1024 * 1024
MAX_OPTIONAL_DATA = 1024 * 1024
MAIN_HEADER = struct.Struct("<3sHBI4s40sIII")
RECORD_HEADER = struct.Struct("<4sIIII")


class InvalidCapture(ValueError):
    pass


def read_exact(stream, length, label):
    offset = stream.tell()
    data = stream.read(length)
    if len(data) != length:
        raise InvalidCapture(
            f"Truncated {label} at byte {offset}: expected {length} bytes, "
            f"found {len(data)}"
        )
    return data


def inspect_capture(path, first_count):
    directions = Counter()
    opcodes = Counter()
    connections = Counter()
    first_packets = []
    payload_bytes = 0
    packet_count = 0
    last_ticks = None

    with path.open("rb") as stream:
        header = MAIN_HEADER.unpack(read_exact(stream, MAIN_HEADER.size, "file header"))
        magic, version, sniffer_id, build, locale, key, started, start_ticks, optional = header
        if magic != b"PKT" or version != 0x0301:
            raise InvalidCapture("Expected a PKT 3.1 file header")
        if any(byte < 65 or (90 < byte < 97) or byte > 122 for byte in locale):
            raise InvalidCapture("Locale must contain four ASCII letters")
        if optional > MAX_OPTIONAL_DATA:
            raise InvalidCapture(f"File optional header is too large: {optional}")
        read_exact(stream, optional, "file optional header")

        while True:
            offset = stream.tell()
            raw_header = stream.read(RECORD_HEADER.size)
            if not raw_header:
                break
            if len(raw_header) != RECORD_HEADER.size:
                raise InvalidCapture(f"Truncated packet header at byte {offset}")

            direction, connection, ticks, optional, length = RECORD_HEADER.unpack(raw_header)
            if direction not in (b"SMSG", b"CMSG"):
                raise InvalidCapture(f"Unknown packet direction at byte {offset}")
            if optional > MAX_OPTIONAL_DATA:
                raise InvalidCapture(f"Packet optional header is too large at byte {offset}")
            if length < 4 or length > MAX_PAYLOAD + 4:
                raise InvalidCapture(f"Invalid packet length {length} at byte {offset}")

            read_exact(stream, optional, "packet optional header")
            opcode = struct.unpack("<I", read_exact(stream, 4, "opcode"))[0]
            read_exact(stream, length - 4, "packet payload")
            elapsed = (ticks - start_ticks) & 0xFFFFFFFF
            if last_ticks is not None and elapsed < last_ticks:
                raise InvalidCapture(f"Packet timestamps move backwards at byte {offset}")
            last_ticks = elapsed

            name = direction.decode("ascii")
            opcode_name = f"{name} 0x{opcode:08X}"
            directions[name] += 1
            opcodes[opcode_name] += 1
            connections[connection] += 1
            packet_count += 1
            payload_bytes += length - 4
            if len(first_packets) < first_count:
                first_packets.append({
                    "number": packet_count,
                    "direction": name,
                    "opcode": f"0x{opcode:08X}",
                    "payload_bytes": length - 4,
                    "connection_id": connection,
                    "elapsed_ms": elapsed,
                })

    return {
        "file": str(path.resolve()),
        "format": "PKT 3.1",
        "build": build,
        "expected_build": 71240,
        "build_matches": build == 71240,
        "sniffer_id": sniffer_id,
        "locale": locale.decode("ascii"),
        "session_key_is_zero": not any(key),
        "started_utc": datetime.fromtimestamp(started, timezone.utc).isoformat(),
        "packets": packet_count,
        "payload_bytes": payload_bytes,
        "duration_ms": last_ticks or 0,
        "directions": dict(directions),
        "connections": dict(connections),
        "top_opcodes": dict(opcodes.most_common(20)),
        "first_packets": first_packets,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="PKT 3.1 capture file")
    parser.add_argument("--first", type=int, default=10, help="Number of first packets to list")
    parser.add_argument("--json", action="store_true", help="Print a JSON report")
    arguments = parser.parse_args()
    if arguments.first < 0 or arguments.first > 1000:
        parser.error("--first must be between 0 and 1000")

    try:
        report = inspect_capture(arguments.capture, arguments.first)
    except (OSError, InvalidCapture, OverflowError, struct.error, ValueError) as error:
        print(f"Invalid capture: {error}", file=sys.stderr)
        return 1

    if arguments.json:
        print(json.dumps(report, indent=2))
        return 0

    print(f"Valid {report['format']}, build {report['build']}, locale {report['locale']}")
    if not report["build_matches"]:
        print(f"Build differs from expected {report['expected_build']}")
    print(f"Started {report['started_utc']}")
    print(f"Packets {report['packets']}, payload {report['payload_bytes']} bytes, "
          f"duration {report['duration_ms']} ms")
    print("Directions " + ", ".join(f"{name}={count}" for name, count in report["directions"].items()))
    for packet in report["first_packets"]:
        print(f"{packet['number']:6}  {packet['direction']}  {packet['opcode']}  "
              f"{packet['payload_bytes']:8} bytes  connection={packet['connection_id']}  "
              f"+{packet['elapsed_ms']} ms")
    print("Most frequent opcodes")
    for opcode, count in report["top_opcodes"].items():
        print(f"  {opcode}  {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
