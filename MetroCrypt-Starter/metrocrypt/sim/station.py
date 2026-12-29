from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..crypto.chain import Passport, Record, header_hash, record_hash
from ..crypto.keys import PublicDirectory
from ..crypto.signing import sign
from ..metro.graph import END
from ..metro.routing import Adjacency
from .verifier import inspect_stamps


def stamp(packet: Passport, me: int, private_key: Ed25519PrivateKey, next_code: int, t: int) -> Passport:

    if type(me) is not int or not 1 <= me <= 65534:
        raise ValueError("invalid station code")

    if type(next_code) is not int or not (1 <= next_code <= 65534 or next_code == END):
        raise ValueError("invalid next station")

    if type(t) is not int or not 0 <= t < 2**64:
        raise ValueError("invalid timestamp")

    if len(packet.records) == 0:
        i = 1
        prev = 0
        h_prev = header_hash(packet.header)
        expected = packet.header.a

        previous_time = packet.header.t_0

    else:
        last = packet.records[len(packet.records) - 1]

        i = len(packet.records) + 1
        prev = last.station
        h_prev = record_hash(last)
        expected = last.next

        previous_time = last.t_i

    if me != expected:
        raise ValueError("unexpected station")

    if t < previous_time:
        raise ValueError("invalid timestamp order")

    if ((me == packet.header.b) and (next_code != END)) or ((me != packet.header.b) and (next_code == END)) :
        raise ValueError("invalid destination sentinel")

    record = Record(
        i=i,
        prev=prev,
        station=me,
        next=next_code,
        t_i=t,
        h_prev=h_prev,
        sig_i=b''
    )

    signature = sign(private_key, record_hash(record))

    record = Record(
        i=i,
        prev=prev,
        station=me,
        next=next_code,
        t_i=t,
        h_prev=h_prev,
        sig_i=signature
    )

    return Passport(
        header=packet.header,
        records=packet.records + (record,)
    )


def forward(packet: Passport, me: int, private_key: Ed25519PrivateKey, next_code: int, t: int,
            g: Adjacency, directory: PublicDirectory, tolerance: int = 1) -> Passport:

    if type(tolerance) is not int or tolerance < 0:
        raise ValueError("invalid tolerance")

    if type(me) is not int or type(next_code) is not int:
        raise ValueError("invalid station code")

    if type(t) is not int or not 0 <= t < 2**64:
        raise ValueError("invalid timestamp")

    errors, path = inspect_stamps(
        packet,
        directory.ali.signing,
        directory.stations,
        g,
        tolerance,
        complete=False
    )

    if errors:
        raise ValueError("invalid incoming passport")

    if me not in directory.stations:
        raise ValueError("unknown station")

    if len(packet.records) == 0:
        expected = packet.header.a

        if t < packet.header.t_0:
            raise ValueError("invalid timestamp")

    else:
        previous = packet.records[-1]
        expected = previous.next

        if me not in g.get(previous.station, {}):
            raise ValueError("invalid incoming edge")

        required_time = max(
            0,
            g[previous.station][me] - tolerance
        )

        if t - previous.t_i < required_time:
            raise ValueError("invalid timestamp")

    if me != expected:
        raise ValueError("unexpected station")

    if me == packet.header.b:
        if next_code != END:
            raise ValueError("destination must use END")

    else:
        if next_code == END:
            raise ValueError("END is only for destination")

        if next_code not in g.get(me, {}):
            raise ValueError("invalid outgoing edge")

    return stamp(
        packet,
        me,
        private_key,
        next_code,
        t
    )