from collections.abc import Sequence
from dataclasses import dataclass

from .routing import Adjacency, dijkstra, has_loop, k_shortest_paths, path_time


@dataclass(frozen=True)
class Comparison:
    distance: int
    best: int
    best_path: tuple[int, ...]
    delta: int
    ratio: float | None
    rank: int | None
    elapsed: int
    delay: int
    loop: bool


def compare(g: Adjacency, path: Sequence[int], timestamps: Sequence[int], k: int = 10) -> Comparison:
    if len(path) != len(timestamps) or not path:
        raise ValueError("Expected one timestamp per station")
    distance = path_time(g, path)
    shortest = dijkstra(g, path[0], path[-1])
    if shortest is None:
        raise ValueError("Destination is unreachable")
    best, best_path = shortest
    elapsed = timestamps[-1] - timestamps[0]
    rank = None
    for i, (_, candidate) in enumerate(k_shortest_paths(g, path[0], path[-1], k), 1):
        if tuple(candidate) == tuple(path):
            rank = i
            break
    return Comparison(distance, best, tuple(best_path), distance - best,
                      distance / best if best else None, rank, elapsed,
                      elapsed - distance, has_loop(path))
