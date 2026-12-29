from collections.abc import Iterator
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..crypto.chain import serialize, serialize_json
from ..crypto.keys import Keys
from ..metro.graph import ClosureNotice, Graph, apply_closure
from ..metro.routing import dijkstra, k_shortest_paths, path_time
from . import attacks
from .journey import run_journey
from .verifier import REJECTED, Finding, Report, receive


SCENARIOS = (
    "normal", "alternative", "equal-time", "loop", "closure", "delay",
    "changed-time", "changed-next", "missing-stamp", "missing-last", "reordered-stamps",
    "invalid-stamp", "changed-message", "changed-tag", "replay", "nonadjacent",
    "impossible-time", "invalid-closure",
)


def simulate(g: Graph, keys: Keys, src: int, dst: int, message: str, scenario: str = "normal",
             *, k: int = 10, tolerance: int = 1, close_edge: tuple[int, int] | None = None,
             passport_json: Path | None = None) -> Iterator[Report]:
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario: {scenario}")
    if k < 1 or tolerance < 0:
        raise ValueError("k must be positive and tolerance must not be negative")

    if scenario == "invalid-closure":
        yield _invalid_closure(g, keys, src, dst, close_edge)
        return

    if scenario == "closure" and close_edge is None:
        close_edge = _last_edge(g, src, dst)
    if close_edge is not None:
        notice = ClosureNotice.issue(*close_edge, keys.control)
        g = apply_closure(g, notice, keys.public.control)

    shortest = dijkstra(g, src, dst)
    if shortest is None:
        raise ValueError("Destination is unreachable")
    best, path = shortest
    signing_map = g  # نقشه ای که ایستگاه ها با آن مهر می زنند
    times = None

    if scenario in ("alternative", "equal-time"):
        path = _other_route(g, src, dst, k, best, path, equal=scenario == "equal-time")
    elif scenario == "loop":
        _need(len(path) >= 2)
        path = path[:2] + path  # برو، برگرد، دوباره برو
    elif scenario == "delay":
        _need(len(path) >= 2)
        times = _clock(g, path)
        times[-1] += 13
    elif scenario == "nonadjacent":
        _need(src != dst and dst not in g[src])
        signing_map = {src: {dst: best}, dst: {src: best}}  # نقشه ی ساختگی
        path = [src, dst]
    elif scenario == "impossible-time":
        _need(len(path) >= 2)
        times = _clock(g, path)
        first, second = path[0], path[1]
        gap = g[first][second] - tolerance - 1
        _need(gap >= 0 and g[first][second] > 1)
        times[1] = times[0] + gap
        signing_map = {node: dict(neighbors) for node, neighbors in g.items()}
        signing_map[first][second] = signing_map[second][first] = 1

    packet = run_journey(signing_map, keys, path, message, timestamps=times, tolerance=tolerance)

    if scenario == "changed-time":
        packet = attacks.changed_timestamp(packet, 1)
    elif scenario == "changed-next":
        _need(len(packet.records) >= 2)
        record = packet.records[1]
        real = (record.prev, record.station, record.next)
        other = next((code for code in sorted(g) if code not in real), None)
        _need(other is not None)
        packet = attacks.changed_next(packet, 1, other)
    elif scenario == "missing-stamp":
        _need(len(packet.records) >= 3)
        packet = attacks.remove_stamp(packet, 1)
    elif scenario == "missing-last":
        packet = attacks.remove_stamp(packet, len(packet.records) - 1)
    elif scenario == "reordered-stamps":
        packet = attacks.swap_stamps(packet, 0, 1)
    elif scenario == "invalid-stamp":
        packet = attacks.invalid_stamp_signature(packet, 1)
    elif scenario == "changed-message":
        packet = attacks.damaged_ciphertext(packet)
    elif scenario == "changed-tag":
        packet = attacks.damaged_tag(packet)

    if passport_json is not None:
        passport_json = Path(passport_json)
        passport_json.parent.mkdir(parents=True, exist_ok=True)
        passport_json.write_text(serialize_json(packet), encoding="utf-8")

    wire = serialize(packet)
    seen_ids = set()
    for _ in range(2 if scenario == "replay" else 1):
        yield receive(wire, keys.mohsen.exchange, keys.public, g, seen_ids,
                      tolerance=tolerance, k=k)


def _need(condition: bool) -> None:
    if not condition:
        raise ValueError("This scenario is not possible on this map and route")


def _clock(g, path, start: int = 1000) -> list[int]:
    return [start + path_time(g, path[:i + 1]) for i in range(len(path))]


def _other_route(g, src, dst, k, best, best_path, *, equal):
    for cost, path in k_shortest_paths(g, src, dst, k):
        if path != best_path and (cost == best) == equal:
            return path
    raise ValueError("No such route was found")


def _last_edge(g, src, dst):
    shortest = dijkstra(g, src, dst)
    _need(shortest is not None and len(shortest[1]) >= 2)
    return shortest[1][-2], shortest[1][-1]


def _invalid_closure(g, keys, src, dst, close_edge):
    a, b = close_edge or _last_edge(g, src, dst)
    notice = ClosureNotice.issue(a, b, Ed25519PrivateKey.generate())  # امضای تقلبی
    try:
        apply_closure(g, notice, keys.public.control)
    except ValueError:
        return Report(REJECTED, errors=(Finding("invalid_closure"),))
    raise AssertionError("A forged closure was accepted")
