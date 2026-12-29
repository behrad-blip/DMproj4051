import os
from collections.abc import Sequence

from ..crypto.chain import MAX_LONG_LONG, Header, Passport, header_hash
from ..crypto.keys import EndpointKeys, Keys, PublicEndpoint
from ..crypto.message import associated_data, derive_key, seal
from ..crypto.signing import sign
from ..metro.graph import END, station_code
from ..metro.routing import Adjacency, path_time
from .station import forward


def create_passport(a: int, b: int, t_0: int, message: str, ali: EndpointKeys,
                    mohsen: PublicEndpoint) -> Passport:
    station_code(a)
    station_code(b)
    if type(t_0) is not int or not 0 <= t_0 <= MAX_LONG_LONG:
        raise ValueError("Invalid creation time")
    msg_id = os.urandom(16)

    key = derive_key(ali.exchange, mohsen.exchange, msg_id)
    nonce, ciphertext, tag = seal(key, message, associated_data(msg_id, a, b))

    unsigned = Header(msg_id, a, b, t_0, nonce, ciphertext, tag, b"")
    signature = sign(ali.signing, header_hash(unsigned))
    header = Header(msg_id, a, b, t_0, nonce, ciphertext, tag, signature)
    return Passport(header)


def run_journey(g: Adjacency, keys: Keys, path: Sequence[int], message: str,
                *, start_time: int = 1000, timestamps: Sequence[int] | None = None,
                tolerance: int = 1) -> Passport:
    path_time(g, path)  # اگر مسیر خالی یا بدون یال باشد خطا می دهد

    if timestamps is None:
        timestamps = [start_time]
        for a, b in zip(path, path[1:]):
            timestamps.append(timestamps[-1] + g[a][b])
    if len(timestamps) != len(path):
        raise ValueError("Expected one timestamp per station")

    packet = create_passport(path[0], path[-1], max(0, timestamps[0] - 2), message,
                             keys.ali, keys.public.mohsen)
    for index, (me, t) in enumerate(zip(path, timestamps)):
        next_code = path[index + 1] if index + 1 < len(path) else END
        packet = forward(packet, me, keys.stations[me], next_code, t, g, keys.public, tolerance)
    return packet
