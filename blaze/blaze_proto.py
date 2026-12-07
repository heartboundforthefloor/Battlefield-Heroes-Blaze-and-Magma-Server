"""
blaze_proto.py

Python port of the packet-framing + TDF (Tagged Data Field) codec from
GamePacketClass.cs (the EA/BioWare "Blaze" protocol). Verified against a real
capture: encoding the same fields the original packet contained reproduces
the original bytes exactly (see test_roundtrip.py).

This module is deliberately dependency-free (stdlib only) so it can be used
both to build a test/mock server and to decode captures for debugging.
"""

from __future__ import annotations

import socket
import struct
import threading
from dataclasses import dataclass, field
from typing import Any, List, Optional, Union


# --------------------------------------------------------------------------
# Low-level integer / string / tag helpers (mirrors CompressInteger,
# DecompressInteger, ReadString/WriteString, Label2Tag/TagToLabel)
# --------------------------------------------------------------------------

def compress_integer(value: int) -> bytes:
    """Variable-length integer encoding used for every TDF integer field."""
    out = bytearray()
    if value < 0x40:
        out.append(value & 0xFF)
        return bytes(out)
    out.append((value & 0x3F) | 0x80)
    shift = value >> 6
    while shift >= 0x80:
        out.append((shift & 0x7F) | 0x80)
        shift >>= 7
    out.append(shift & 0xFF)
    return bytes(out)


def decompress_integer(buf: memoryview, pos: int) -> tuple[int, int]:
    """Returns (value, new_pos)."""
    bytes_read = []
    while True:
        b = buf[pos]
        pos += 1
        bytes_read.append(b)
        if b < 0x80:
            break
    result = bytes_read[0] & 0x3F
    shift = 6
    for b in bytes_read[1:]:
        result |= (b & 0x7F) << shift
        shift += 7
    return result, pos


def write_string(value: str) -> bytes:
    """Length-prefixed (compressed int, includes the trailing NUL), NUL-terminated string."""
    raw = value.encode("latin-1")
    length = len(raw) + 1
    return compress_integer(length) + raw + b"\x00"


def read_string(buf: memoryview, pos: int) -> tuple[str, int]:
    length, pos = decompress_integer(buf, pos)
    raw = bytes(buf[pos:pos + length - 1]) if length > 0 else b""
    pos += max(length - 1, 0)
    pos += 1  # trailing NUL
    return raw.decode("latin-1"), pos


def label_to_tag(label: str) -> bytes:
    """Packs a <=4 char label into the 3-byte compact tag (top 3 bytes of a TDF tag)."""
    label = (label + "\0\0\0\0")[:4]
    buff = [ord(c) & 0xFF for c in label]
    res = [0, 0, 0]
    res[0] |= (buff[0] & 0x40) << 1
    res[0] |= (buff[0] & 0x10) << 2
    res[0] |= (buff[0] & 0x0F) << 2
    res[0] |= (buff[1] & 0x40) >> 5
    res[0] |= (buff[1] & 0x10) >> 4

    res[1] |= (buff[1] & 0x0F) << 4
    res[1] |= (buff[2] & 0x40) >> 3
    res[1] |= (buff[2] & 0x10) >> 2
    res[1] |= (buff[2] & 0x0C) >> 2

    res[2] |= (buff[2] & 0x03) << 6
    res[2] |= (buff[3] & 0x40) >> 1
    res[2] |= (buff[3] & 0x1F)
    return bytes(x & 0xFF for x in res)


def tag_to_label(tag3: bytes) -> str:
    """Inverse of label_to_tag; tag3 is the 3 packed bytes (not including the type byte)."""
    buff = list(tag3) + [0]
    res = [0, 0, 0, 0]
    res[0] |= (buff[0] & 0x80) >> 1
    res[0] |= (buff[0] & 0x40) >> 2
    res[0] |= (buff[0] & 0x30) >> 2
    res[0] |= (buff[0] & 0x0C) >> 2

    res[1] |= (buff[0] & 0x02) << 5
    res[1] |= (buff[0] & 0x01) << 4
    res[1] |= (buff[1] & 0xF0) >> 4

    res[2] |= (buff[1] & 0x08) << 3
    res[2] |= (buff[1] & 0x04) << 2
    res[2] |= (buff[1] & 0x03) << 2
    res[2] |= (buff[2] & 0xC0) >> 6

    res[3] |= (buff[2] & 0x20) << 1
    res[3] |= (buff[2] & 0x1F)
    res = [(x & 0xFF) for x in res]
    res = [0x20 if x == 0 else x for x in res]
    # label_to_tag drops bit 0x20, so digits ('0'-'9' = 0x30-0x39) arrive as 0x10-0x19: put it back (FLG1, PRG2, ...)
    res = [x + 0x20 if 0x10 <= x <= 0x1F else x for x in res]
    return bytes(res).decode("latin-1")


def ip_from_string(dotted: str) -> int:
    parts = [int(p) for p in dotted.split(".")]
    if len(parts) != 4:
        return 0
    result = 0
    for i, v in enumerate(parts):
        result |= v << ((3 - i) * 8)
    return result


def hexdump(data: bytes, bytes_per_line: int = 16) -> str:
    lines = []
    for i in range(0, len(data), bytes_per_line):
        chunk = data[i:i + bytes_per_line]
        hexpart = " ".join(f"{b:02X}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{i:08X}  {hexpart:<{bytes_per_line * 3}}  {ascii_part}")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# TDF tree: a minimal, generic representation built from nested dict/list
# describing TDF trees (matches the JSON config schema documented in
# blaze_server.py / example_response.json).
#   {"label": "HOST", "type": "string", "value": "1.2.3.4"}
#   {"label": "PORT", "type": "integer", "value": 1234}
#   {"label": "DATA", "type": "blob", "value": "68656c6c6f"}       # hex string
#   {"label": "VALU", "type": "struct", "value": [ ...tdfs... ]}
#   {"label": "ADDR", "type": "union", "union_type": 0, "value": {...tdf...} | None}
#   {"label": "LIST", "type": "list", "subtype": "integer", "value": [1,2,3]}
# --------------------------------------------------------------------------

TYPE_CODES = {
    "integer": 0x0,
    "string": 0x1,
    "blob": 0x2,
    "struct": 0x3,
    "list": 0x4,
    "doublelist": 0x5,
    "union": 0x6,
    "integerlist": 0x7,
    "doubleval": 0x8,
    "trippleval": 0x9,
    "float": 0xA,
}

# Reverse lookup, used to accept either a type NAME ("struct") or the raw
# integer type CODE (3) for list/doublelist subtypes -- read_tdf produces
# integer codes when decoding a captured packet, but the write-side node
# convention documented for hand-built packets uses string names. Both need
# to work so a hook can decode a packet, tweak one field, and re-encode the
# rest unchanged without needing to know which convention applies where.
TYPE_NAMES_BY_CODE = {v: k for k, v in TYPE_CODES.items()}


def _normalize_subtype_name(subtype) -> str:
    if isinstance(subtype, str):
        return subtype
    if subtype in TYPE_NAMES_BY_CODE:
        return TYPE_NAMES_BY_CODE[subtype]
    raise ValueError(f"Unknown subtype: {subtype!r}")


def write_tdf(node: dict) -> bytes:
    label = node["label"]
    ttype = node["type"]
    type_code = TYPE_CODES[ttype]
    header = label_to_tag(label) + bytes([type_code])

    if ttype == "integer":
        body = compress_integer(int(node["value"]))
    elif ttype == "string":
        body = write_string(str(node["value"]))
    elif ttype == "blob":
        raw = bytes.fromhex(node["value"]) if isinstance(node["value"], str) else bytes(node["value"])
        body = compress_integer(len(raw)) + raw
    elif ttype == "struct":
        parts = [write_tdf(child) for child in node["value"]]
        body = b"".join(parts) + b"\x00"
    elif ttype == "union":
        union_type = node.get("union_type", 0x7F)
        if union_type == 0x7F or node.get("value") is None:
            body = bytes([0x7F])
        else:
            body = bytes([union_type]) + write_tdf(node["value"])
    elif ttype == "float":
        raw = struct.pack(">f", float(node["value"]))[::-1]  # byte-swapped, matches read_tdf
        body = raw
    elif ttype == "doubleval":
        v1, v2 = node["value"]
        body = compress_integer(int(v1)) + compress_integer(int(v2))
    elif ttype == "trippleval":
        v1, v2, v3 = node["value"]
        body = compress_integer(int(v1)) + compress_integer(int(v2)) + compress_integer(int(v3))
    elif ttype == "list":
        subtype = _normalize_subtype_name(node["subtype"])
        subcode = TYPE_CODES[subtype]
        values = node["value"]
        parts = [bytes([subcode]), compress_integer(len(values))]
        for v in values:
            if subtype == "integer":
                parts.append(compress_integer(int(v)))
            elif subtype == "string":
                parts.append(write_string(str(v)))
            elif subtype == "struct":
                # "startswith2": each element starts with a 0x02 marker byte, as Phoenix sent for GameSetup HNET.
                # The stock client's decoder needs it there: without it the rest of GameSetup (REAS) is lost.
                lead = b"\x02" if node.get("startswith2") else b""
                parts.append(lead + b"".join(write_tdf(c) for c in v) + b"\x00")
            elif subtype == "trippleval":
                v1, v2, v3 = v
                parts.append(compress_integer(int(v1)) + compress_integer(int(v2)) + compress_integer(int(v3)))
            elif subtype == "float":
                parts.append(struct.pack(">f", float(v))[::-1])
            else:
                raise ValueError(f"Unsupported list subtype: {subtype}")
        body = b"".join(parts)
    elif ttype == "integerlist":
        values = node["value"]
        parts = [compress_integer(len(values))]
        for v in values:
            parts.append(compress_integer(int(v)))
        body = b"".join(parts)
    elif ttype == "doublelist":
        # subtype1/subtype2 may be given as type names ("integer"/"string"/"struct")
        # to match the "list" node convention, or as raw type-code ints (as produced
        # by read_tdf when decoding a captured packet).
        subtype1 = TYPE_CODES.get(node["subtype1"], node["subtype1"])
        subtype2 = TYPE_CODES.get(node["subtype2"], node["subtype2"])
        value1, value2 = node["value1"], node["value2"]
        if len(value1) != len(value2):
            raise ValueError("doublelist value1/value2 must be the same length")
        parts = [bytes([subtype1, subtype2]), compress_integer(len(value1))]

        def encode_one(subtype, v):
            if subtype == 0x0:
                return compress_integer(int(v))
            elif subtype == 0x1:
                return write_string(str(v))
            elif subtype == 0x3:
                return b"".join(write_tdf(c) for c in v) + b"\x00"
            elif subtype == 0xA:
                return struct.pack(">f", float(v))[::-1]
            else:
                raise ValueError(f"Unsupported doublelist subtype: {subtype}")

        for v1, v2 in zip(value1, value2):
            parts.append(encode_one(subtype1, v1))
            parts.append(encode_one(subtype2, v2))
        body = b"".join(parts)
    else:
        raise ValueError(f"Unsupported TDF type: {ttype}")

    return header + body


def write_tdf_list(nodes: List[dict]) -> bytes:
    return b"".join(write_tdf(n) for n in nodes)


class _DecodeOpts(threading.local):
    type7_variable = False


_decode_opts = _DecodeOpts()


def read_tdf_stream_variable(payload: bytes) -> List[dict]:
    """read_tdf_stream for packets where type 0x7 is a variable TDF (GameReporting reports)."""
    _decode_opts.type7_variable = True
    try:
        return read_tdf_stream(payload)
    finally:
        _decode_opts.type7_variable = False


def read_tdf(buf: memoryview, pos: int) -> tuple[dict, int]:
    tag3 = bytes(buf[pos:pos + 3])
    type_code = buf[pos + 3]
    pos += 4
    label = tag_to_label(tag3)
    node: dict = {"label": label, "type_code": type_code}

    if type_code == 0x0:
        value, pos = decompress_integer(buf, pos)
        node.update(type="integer", value=value)
    elif type_code == 0x1:
        value, pos = read_string(buf, pos)
        node.update(type="string", value=value)
    elif type_code == 0x2:
        length, pos = decompress_integer(buf, pos)
        node.update(type="blob", value=bytes(buf[pos:pos + length]).hex())
        pos += length
    elif type_code == 0x3:
        children, pos = read_struct(buf, pos)
        node.update(type="struct", value=children)
    elif type_code == 0x6:
        union_type = buf[pos]
        pos += 1
        if union_type == 0x7F:
            node.update(type="union", union_type=union_type, value=None)
        else:
            child, pos = read_tdf(buf, pos)
            node.update(type="union", union_type=union_type, value=child)
    elif type_code == 0x8:  # double value: pair of varints
        v1, pos = decompress_integer(buf, pos)
        v2, pos = decompress_integer(buf, pos)
        node.update(type="doubleval", value=(v1, v2))
    elif type_code == 0x9:  # tripple value
        v1, pos = decompress_integer(buf, pos)
        v2, pos = decompress_integer(buf, pos)
        v3, pos = decompress_integer(buf, pos)
        node.update(type="trippleval", value=(v1, v2, v3))
    elif type_code == 0xA:  # float, byte-swapped
        raw = bytes(buf[pos:pos + 4])[::-1]
        node.update(type="float", value=struct.unpack(">f", raw)[0])
        pos += 4
    elif type_code == 0x4:  # list: one subtype byte + count + values
        subtype = buf[pos]
        pos += 1
        count, pos = decompress_integer(buf, pos)
        values = []
        for _ in range(count):
            if subtype == 0x0:
                v, pos = decompress_integer(buf, pos)
            elif subtype == 0x1:
                v, pos = read_string(buf, pos)
            elif subtype == 0x3:
                v, pos = read_struct(buf, pos)
            elif subtype == 0x9:
                v1, pos = decompress_integer(buf, pos)
                v2, pos = decompress_integer(buf, pos)
                v3, pos = decompress_integer(buf, pos)
                v = (v1, v2, v3)
            elif subtype == 0xA:
                raw = bytes(buf[pos:pos + 4])[::-1]
                v = struct.unpack(">f", raw)[0]
                pos += 4
            else:
                raise ValueError(f"Unsupported list subtype 0x{subtype:X} in field {label!r} at pos {pos}")
            values.append(v)
        node.update(type="list", subtype=subtype, value=values)
    elif type_code == 0x7 and _decode_opts.type7_variable:
        # GameReporting payloads use 0x7 as a "variable" TDF: a present byte, then the TDF type id and a struct body
        present = buf[pos]
        pos += 1
        if present:
            tdf_id, pos = decompress_integer(buf, pos)
            children, pos = read_struct(buf, pos)
            node.update(type="variable", tdf_id=tdf_id, value=children)
        else:
            node.update(type="variable", tdf_id=None, value=None)
    elif type_code == 0x7:  # integer list: count + varints, no subtype byte
        count, pos = decompress_integer(buf, pos)
        values = []
        for _ in range(count):
            v, pos = decompress_integer(buf, pos)
            values.append(v)
        node.update(type="integerlist", value=values)
    elif type_code == 0x5:  # double list: two subtype bytes + count + two parallel arrays
        subtype1 = buf[pos]
        subtype2 = buf[pos + 1]
        pos += 2
        count, pos = decompress_integer(buf, pos)

        def read_one(subtype, pos):
            if subtype == 0x0:
                return decompress_integer(buf, pos)
            elif subtype == 0x1:
                return read_string(buf, pos)
            elif subtype == 0x3:
                return read_struct(buf, pos)
            elif subtype == 0xA:
                raw = bytes(buf[pos:pos + 4])[::-1]
                return struct.unpack(">f", raw)[0], pos + 4
            else:
                raise ValueError(f"Unsupported double-list subtype 0x{subtype:X} in field {label!r} at pos {pos}")

        list1, list2 = [], []
        for _ in range(count):
            v1, pos = read_one(subtype1, pos)
            list1.append(v1)
            v2, pos = read_one(subtype2, pos)
            list2.append(v2)
        node.update(type="doublelist", subtype1=subtype1, subtype2=subtype2, value1=list1, value2=list2)
    else:
        raise ValueError(f"Unsupported/unknown TDF type 0x{type_code:X} at pos {pos - 4} (label={label!r})")

    return node, pos


def read_struct(buf: memoryview, pos: int) -> tuple[List[dict], int]:
    children = []
    while True:
        b = buf[pos]
        if b == 0:
            pos += 1
            break
        if b == 2:
            pos += 1  # "startswith2" marker byte; consumed and dropped
        child, pos = read_tdf(buf, pos)
        children.append(child)
    return children, pos


def read_tdf_stream(payload: bytes) -> List[dict]:
    """Reads TDFs until the payload is fully consumed.

    Note: GamePacketClass.cs's ReadPacketContent loops `while (m.Position <
    m.Length - 4)`, stopping 4 bytes short of the end. Testing against real
    captured traffic (not just the single sample packet) showed that quirk
    silently drops the final field on many real packets — it only happened
    to look correct on the one packet it was checked against originally.
    This version reads to the true end of the payload instead.
    """
    buf = memoryview(payload)
    pos = 0
    nodes = []
    while pos < len(buf):
        node, pos = read_tdf(buf, pos)
        nodes.append(node)
    if pos != len(buf):
        raise ValueError(f"TDF stream did not consume exactly to the end: pos={pos}, len={len(buf)}")
    return nodes


# --------------------------------------------------------------------------
# Packet framing
# --------------------------------------------------------------------------

@dataclass
class Header:
    length: int
    component: int
    command: int
    error: int
    qtype: int
    id: int
    ext_length: int = 0


def build_packet(component: int, command: int, error: int, qtype: int, packet_id: int,
                  content_tdfs: List[dict]) -> bytes:
    """Mirrors Game.CreatePacket: encodes the TDF list, computes Length/extLength,
    and (matching the original's behaviour) forces the low byte of QType based on
    whether the payload exceeds 64KB."""
    payload = write_tdf_list(content_tdfs)
    length = len(payload)

    header = bytearray()
    header += struct.pack(">H", length & 0xFFFF)
    header += struct.pack(">H", component)
    header += struct.pack(">H", command)
    header += struct.pack(">H", error)
    qtype_hi = (qtype >> 8) & 0xFF
    header += bytes([qtype_hi, 0x00])  # low byte fixed up below
    header += struct.pack(">H", packet_id)

    if length > 0xFFFF:
        header[9] = 0x10
        header += struct.pack(">H", (length >> 16) & 0xFFFF)
    else:
        header[9] = 0x00

    return bytes(header) + payload


def build_packet_from_raw_content(component: int, command: int, error: int, qtype: int,
                                   packet_id: int, payload: bytes) -> bytes:
    """Like build_packet, but takes an already-encoded payload (e.g. loaded from a
    captured .bin file) instead of a TDF tree."""
    length = len(payload)
    header = bytearray()
    header += struct.pack(">H", length & 0xFFFF)
    header += struct.pack(">H", component)
    header += struct.pack(">H", command)
    header += struct.pack(">H", error)
    header += bytes([(qtype >> 8) & 0xFF, 0x00])
    header += struct.pack(">H", packet_id)
    if length > 0xFFFF:
        header[9] = 0x10
        header += struct.pack(">H", (length >> 16) & 0xFFFF)
    else:
        header[9] = 0x00
    return bytes(header) + payload


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("socket closed while reading")
        buf += chunk
    return bytes(buf)


class PacketTooLarge(ValueError):
    pass


def read_packet(sock: socket.socket, max_len: int | None = None) -> tuple[Header, bytes]:
    """Reads one full packet (header + payload) from a connected socket.
    With max_len, a header announcing a bigger payload raises PacketTooLarge before
    anything is buffered (the extended length allows up to 4 GB per packet)."""
    raw_header = _recv_exact(sock, 12)
    length, component, command, error, qtype, packet_id = struct.unpack(">HHHHHH", raw_header)
    ext_length = 0
    if qtype & 0x10:
        ext_length = struct.unpack(">H", _recv_exact(sock, 2))[0]
    total_len = length + (ext_length << 16)
    if max_len is not None and total_len > max_len:
        raise PacketTooLarge(f"packet of {total_len} bytes is over the {max_len}-byte limit")
    content = _recv_exact(sock, total_len) if total_len else b""
    return Header(length, component, command, error, qtype, packet_id, ext_length), content
