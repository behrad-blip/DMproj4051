"""Local corrupted-packet fixtures for exercising defensive checks."""

from dataclasses import replace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..crypto.chain import Passport, record_hash


def _check_index(packet: Passport, index: int) -> None:
    if not 0 <= index < len(packet.records):
        raise ValueError("This route is too short for the chosen scenario")


def _change_record(packet: Passport, index: int, **changes) -> Passport:
    records = list(packet.records)
    records[index] = replace(records[index], **changes)
    return replace(packet, records=tuple(records))


def _flip_bit(data: bytes) -> bytes:
    if not data:
        raise ValueError("Nothing to change in an empty field")
    return bytes([data[0] ^ 1]) + data[1:]


def changed_timestamp(packet: Passport, index: int) -> Passport:
    _check_index(packet, index)
    return _change_record(packet, index, t_i=packet.records[index].t_i + 1)


def changed_next(packet: Passport, index: int, next_code: int) -> Passport:
    _check_index(packet, index)
    return _change_record(packet, index, next=next_code)


def remove_stamp(packet: Passport, index: int) -> Passport:
    _check_index(packet, index)
    return replace(packet, records=packet.records[:index] + packet.records[index + 1:])


def swap_stamps(packet: Passport, first: int, second: int) -> Passport:
    _check_index(packet, first)
    _check_index(packet, second)
    records = list(packet.records)
    records[first], records[second] = records[second], records[first]
    return replace(packet, records=tuple(records))


def invalid_stamp_signature(packet: Passport, index: int) -> Passport:
    _check_index(packet, index)
    stranger = Ed25519PrivateKey.generate()  # کلید ناشناس
    return _change_record(packet, index, sig_i=stranger.sign(record_hash(packet.records[index])))


def damaged_ciphertext(packet: Passport) -> Passport:
    return replace(packet, header=replace(packet.header, C=_flip_bit(packet.header.C)))


def damaged_tag(packet: Passport) -> Passport:
    return replace(packet, header=replace(packet.header, tag=_flip_bit(packet.header.tag)))
