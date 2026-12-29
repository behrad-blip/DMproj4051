from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..crypto.chain import (MAX_LONG_LONG, MAX_SHORT, Passport, Record,
                            header_hash, record_hash)
from ..crypto.keys import PublicDirectory
from ..crypto.signing import sign
from ..metro.graph import END, NO_STATION, station_code
from ..metro.routing import Adjacency
from .verifier import inspect_stamps


def stamp(packet: Passport, me: int, private_key: Ed25519PrivateKey, next_code: int, t: int) -> Passport:
    station_code(me)
    if next_code != END:
        station_code(next_code)
    last = packet.records[-1] if packet.records else None

    # آیا نوبت همین ایستگاه است؟
    expected = last.next if last else packet.header.a
    if me != expected:
        raise ValueError(f"Unexpected station {me}")
    # نشانه ی پایان فقط در مقصد مجاز است
    if next_code == END and me != packet.header.b:
        raise ValueError("END is only allowed at the destination")
    index = len(packet.records) + 1
    if index > MAX_SHORT:
        raise ValueError("Too many stamps")
    if type(t) is not int or not 0 <= t <= MAX_LONG_LONG:
        raise ValueError("Invalid timestamp")

    previous_hash = record_hash(last) if last else header_hash(packet.header)
    previous_station = last.station if last else NO_STATION
    # اول مهر را بدون امضا می سازیم، بعد هش آن را امضا می کنیم
    unsigned = Record(index, previous_station, me, next_code, t, previous_hash, b"")
    signature = sign(private_key, record_hash(unsigned))
    record = Record(index, previous_station, me, next_code, t, previous_hash, signature)
    return Passport(packet.header, packet.records + (record,))


def forward(packet: Passport, me: int, private_key: Ed25519PrivateKey, next_code: int, t: int,
            g: Adjacency, directory: PublicDirectory, tolerance: int = 1) -> Passport:
    errors, _ = inspect_stamps(packet, directory.ali.signing, directory.stations, g,
                               tolerance, complete=False)
    if errors:
        raise ValueError("Refusing a bad passport: " + ", ".join(map(str, errors)))
    if me not in g:
        raise ValueError(f"Unknown station {me}")
    if next_code != END and next_code not in g[me]:
        raise ValueError(f"No edge between {me} and {next_code}")
    if packet.records:
        last = packet.records[-1]
        if me not in g.get(last.station, {}):
            raise ValueError(f"No edge between {last.station} and {me}")
        if t - last.t_i < g[last.station][me] - tolerance:
            raise ValueError("Arrival is too early")
    return stamp(packet, me, private_key, next_code, t)
