from collections.abc import Mapping, MutableSet, Set
from dataclasses import dataclass
from threading import Lock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from ..crypto.chain import Passport, deserialize, header_hash, record_hash, serialize
from ..crypto.keys import PublicDirectory
from ..crypto.message import (MessageError, MessageTextError, associated_data,
                              derive_key, open_message)
from ..crypto.signing import check
from ..metro.compare import Comparison, compare
from ..metro.graph import END, NO_STATION
from ..metro.routing import Adjacency


VALID_SHORTEST = "VALID-SHORTEST"
VALID_ALTERNATIVE = "VALID-ALTERNATIVE"
REJECTED = "REJECTED"

# قفلی برای اینکه دو تحویل همزمان هر دو قبول نشوند
_REPLAY_LOCK = Lock()


@dataclass(frozen=True)
class Finding:
    code: str
    position: int | None = None

    def __str__(self) -> str:
        return self.code if self.position is None else f"{self.code}({self.position})"


@dataclass(frozen=True)
class Report:
    status: str
    path: tuple[int, ...] = ()
    errors: tuple[Finding, ...] = ()
    comparison: Comparison | None = None
    message: str | None = None

    @property
    def first_bad_record(self) -> int | None:
        return min((e.position for e in self.errors if e.position is not None), default=None)


def inspect_stamps(packet: Passport, sender_key: Ed25519PublicKey,
                   station_keys: Mapping[int, Ed25519PublicKey], g: Adjacency,
                   tolerance: int, *, complete: bool) -> tuple[list[Finding], list[int]]:
    try:
        serialize(packet)  # اندازه ی همه ی فیلدها را بررسی می کند
    except ValueError:
        return [Finding("malformed_packet")], []

    errors = []
    header = packet.header
    if not check(sender_key, header.sig_0, header_hash(header)):
        errors.append(Finding("bad_sender_sig"))

    previous = None
    expected_hash = header_hash(header)
    for position, record in enumerate(packet.records, 1):
        # ۱) امضای خود مهر
        if not check(station_keys.get(record.station), record.sig_i, record_hash(record)):
            errors.append(Finding("bad_sig", position))
        # ۲) اتصال زنجیره
        if record.h_prev != expected_hash:
            errors.append(Finding("broken_link", position))
        # ۳) ترتیب
        previous_station = previous.station if previous else NO_STATION
        if (record.i != position or record.prev != previous_station
                or (previous and record.station != previous.next)
                or (record.next == END and record.station != header.b)):
            errors.append(Finding("wrong_order", position))
        # ۴) وجود یال و ۵) زمان
        if previous:
            weight = g.get(previous.station, {}).get(record.station)
            if weight is None:
                errors.append(Finding("no_edge", position))
            elif record.t_i - previous.t_i < weight - tolerance:
                errors.append(Finding("bad_time", position))
        expected_hash = record_hash(record)
        previous = record

    path = [record.station for record in packet.records]
    if path and path[0] != header.a:
        errors.append(Finding("incomplete_path", 1))
    elif complete:
        if not path:
            errors.append(Finding("incomplete_path"))
        elif path[-1] != header.b or packet.records[-1].next != END:
            errors.append(Finding("incomplete_path", len(path)))
    return errors, path


def verify(packet: Passport, sender_key: Ed25519PublicKey,
           station_keys: Mapping[int, Ed25519PublicKey], g: Adjacency,
           seen_ids: Set[bytes], tolerance: int = 1) -> tuple[list[Finding], list[int]]:
    errors, path = inspect_stamps(packet, sender_key, station_keys, g, tolerance, complete=True)
    if packet.header.msg_id in seen_ids:
        errors.insert(0, Finding("replay"))
    return errors, path


def _rejected(errors, path=()):
    return Report(REJECTED, tuple(path), tuple(errors))


def receive(packet: Passport | bytes, private_key: X25519PrivateKey, directory: PublicDirectory,
            g: Adjacency, seen_ids: MutableSet[bytes], *, tolerance: int = 1, k: int = 10) -> Report:
    if isinstance(packet, bytes):
        try:
            packet = deserialize(packet)
        except ValueError:
            return _rejected([Finding("malformed_packet")])

    errors, path = verify(packet, directory.ali.signing, directory.stations, g, seen_ids, tolerance)
    if errors:
        return _rejected(errors, path)

    header = packet.header
    try:
        key = derive_key(private_key, directory.ali.exchange, header.msg_id)
        message = open_message(key, header.nonce, header.C, header.tag,
                               associated_data(header.msg_id, header.a, header.b))
    except MessageTextError:  # باید قبل از خطای کلی تر بیاید
        return _rejected([Finding("invalid_text")], path)
    except MessageError:
        return _rejected([Finding("bad_tag")], path)

    comparison = compare(g, path, [record.t_i for record in packet.records], k)

    with _REPLAY_LOCK:
        if header.msg_id in seen_ids:
            return _rejected([Finding("replay")], path)
        seen_ids.add(header.msg_id)

    status = VALID_SHORTEST if comparison.delta == 0 else VALID_ALTERNATIVE
    return Report(status, tuple(path), (), comparison, message)
