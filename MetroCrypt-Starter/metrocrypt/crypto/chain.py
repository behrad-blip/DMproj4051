import json
from dataclasses import dataclass
from hashlib import sha256
from string import hexdigits
from struct import calcsize, pack, unpack


HASH_BYTES = 32
SIGNATURE_BYTES = 64
HEADER_BYTES = 124
STAMP_BYTES = 112

MSG_ID_BYTES = 16
NONCE_BYTES = 12
TAG_BYTES = 16
JSON_FORMAT = "metrocrypt-passport-v1"

HEADER_PREFIX = ">16sHHQ12sI"  # msg_id, a, b, t_0, nonce, len(C)  -> 44 bytes
STAMP_BODY = ">HHHHQ32s"       # i, prev, station, next, t_i, h_prev -> 48 bytes
HEADER_PREFIX_BYTES = calcsize(HEADER_PREFIX)
STAMP_BODY_BYTES = calcsize(STAMP_BODY)

MAX_SHORT = 2 ** 16 - 1
MAX_LONG = 2 ** 32 - 1
MAX_LONG_LONG = 2 ** 64 - 1


@dataclass(frozen=True)
class Header:
    msg_id: bytes
    a: int
    b: int
    t_0: int
    nonce: bytes
    C: bytes
    tag: bytes
    sig_0: bytes


@dataclass(frozen=True)
class Record:
    i: int
    prev: int
    station: int
    next: int
    t_i: int
    h_prev: bytes
    sig_i: bytes


@dataclass(frozen=True)
class Passport:
    header: Header
    records: tuple[Record, ...] = ()


def _check_bytes(name: str, value: object, size: int) -> None:
    if not isinstance(value, bytes) or len(value) != size:
        raise ValueError(f"{name} must be exactly {size} bytes")


def _check_number(name: str, value: object, maximum: int) -> None:
    is_integer = isinstance(value, int) and not isinstance(value, bool)
    if not is_integer or not 0 <= value <= maximum:
        raise ValueError(f"{name} must be an unsigned integer up to {maximum}")


def header_hash(header: Header) -> bytes:
    """h_0 = SHA256(msg_id || pack(>HHQ, a, b, t_0) || SHA256(C))."""
    _check_bytes("msg_id", header.msg_id, MSG_ID_BYTES)
    numbers = pack(">HHQ", header.a, header.b, header.t_0)
    return sha256(header.msg_id + numbers + sha256(header.C).digest()).digest()


def record_hash(record: Record) -> bytes:
    """h_i = SHA256(h_prev || R_i). The signature is not part of R_i."""
    _check_bytes("h_prev", record.h_prev, HASH_BYTES)
    body = pack(STAMP_BODY, record.i, record.prev, record.station, record.next, record.t_i, record.h_prev)
    return sha256(record.h_prev + body).digest()


def _check_header(header: Header) -> None:
    _check_bytes("msg_id", header.msg_id, MSG_ID_BYTES)
    _check_number("a", header.a, MAX_SHORT)
    _check_number("b", header.b, MAX_SHORT)
    _check_number("t_0", header.t_0, MAX_LONG_LONG)
    _check_bytes("nonce", header.nonce, NONCE_BYTES)
    if not isinstance(header.C, bytes) or len(header.C) > MAX_LONG:
        raise ValueError("C must be bytes shorter than 2^32")
    _check_bytes("tag", header.tag, TAG_BYTES)
    _check_bytes("sig_0", header.sig_0, SIGNATURE_BYTES)


def _check_record(record: Record) -> None:
    for name in ("i", "prev", "station", "next"):
        _check_number(name, getattr(record, name), MAX_SHORT)
    _check_number("t_i", record.t_i, MAX_LONG_LONG)
    _check_bytes("h_prev", record.h_prev, HASH_BYTES)
    _check_bytes("sig_i", record.sig_i, SIGNATURE_BYTES)


def serialize(packet: Passport) -> bytes:
    """Convert a passport to its binary wire format."""
    header = packet.header
    _check_header(header)

    parts = [
        pack(HEADER_PREFIX, header.msg_id, header.a, header.b, header.t_0, header.nonce, len(header.C)),
        header.C,
        header.tag,
        header.sig_0,
    ]
    for record in packet.records:
        _check_record(record)
        parts.append(pack(STAMP_BODY, record.i, record.prev, record.station, record.next,
                          record.t_i, record.h_prev))
        parts.append(record.sig_i)
    return b"".join(parts)


def deserialize(data: bytes) -> Passport:
    """Read a passport from bytes. Raise ValueError if the bytes are incomplete."""
    if not isinstance(data, bytes):
        raise ValueError("passport data must be bytes")
    if len(data) < HEADER_BYTES:
        raise ValueError("passport is shorter than the fixed header")

    msg_id, a, b, t_0, nonce, c_length = unpack(HEADER_PREFIX, data[:HEADER_PREFIX_BYTES])
    header_end = HEADER_BYTES + c_length
    if len(data) < header_end:
        raise ValueError("ciphertext length does not match the data")

    c_end = HEADER_PREFIX_BYTES + c_length
    ciphertext = data[HEADER_PREFIX_BYTES:c_end]
    tag = data[c_end:c_end + TAG_BYTES]
    sig_0 = data[c_end + TAG_BYTES:header_end]
    header = Header(msg_id, a, b, t_0, nonce, ciphertext, tag, sig_0)

    stamp_data = data[header_end:]
    if len(stamp_data) % STAMP_BYTES != 0:
        raise ValueError("stamp data is not a whole number of 112-byte records")

    records = []
    for start in range(0, len(stamp_data), STAMP_BYTES):
        body = stamp_data[start:start + STAMP_BODY_BYTES]
        signature = stamp_data[start + STAMP_BODY_BYTES:start + STAMP_BYTES]
        i, prev, station, next_code, t_i, h_prev = unpack(STAMP_BODY, body)
        records.append(Record(i, prev, station, next_code, t_i, h_prev, signature))
    return Passport(header, tuple(records))


def serialize_json(packet: Passport) -> str:
    """Wrap the exact wire bytes (as hex) in a small JSON envelope."""
    return json.dumps({"format": JSON_FORMAT, "packet_hex": serialize(packet).hex()})


def deserialize_json(data: str) -> Passport:
    """Read a passport from the JSON envelope made by serialize_json."""
    envelope = json.loads(data)
    if not isinstance(envelope, dict) or set(envelope) != {"format", "packet_hex"}:
        raise ValueError("JSON must contain exactly format and packet_hex")
    if envelope["format"] != JSON_FORMAT:
        raise ValueError(f"unsupported passport format: {envelope['format']!r}")
    packet_hex = envelope["packet_hex"]
    if not isinstance(packet_hex, str) or len(packet_hex) % 2 != 0:
        raise ValueError("packet_hex must be an even-length hex string")
    if any(ch not in hexdigits for ch in packet_hex):
        raise ValueError("packet_hex contains a non-hex character")
    return deserialize(bytes.fromhex(packet_hex))
