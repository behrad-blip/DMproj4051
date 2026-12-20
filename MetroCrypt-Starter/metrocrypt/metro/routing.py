from collections import deque
from collections.abc import Iterable, Mapping, Sequence
from heapq import heappop, heappush

Adjacency = Mapping[int, Mapping[int, int]]
Route = tuple[int, list[int]]


def path_time(g: Adjacency, path: Sequence[int]) -> int:
    if not path or any(v not in g for v in path):
        raise ValueError("Empty route or unknown station")
    total = 0
    for a, b in zip(path, path[1:]):
        if b not in g[a]:
            raise ValueError(f"No edge between {a} and {b}")
        total += g[a][b]
    return total


def _reconstruct(previous, src, dst):
    path = [dst]
    while path[-1] != src:
        path.append(previous[path[-1]])
    return path[::-1]


def dijkstra(g: Adjacency, src: int, dst: int, banned_edges: Iterable[tuple[int, int]] = (),
             banned_nodes: Iterable[int] = ()) -> Route | None:#وزن یال اهمیت دارد 
    excluded = set(banned_nodes)
    forbidden = set(banned_edges)
    if src not in g or dst not in g or src in excluded or dst in excluded:
        return None
    distances = {src: 0}
    previous = {}
    queue = [(0, src)]
    while queue:
        cost, u = heappop(queue)
        if cost != distances[u]:
            continue
        if u == dst:
            return cost, _reconstruct(previous, src, dst)
        for v, weight in g[u].items():
            if v in excluded or (u, v) in forbidden:
                continue
            new_cost = cost + weight
            if new_cost < distances.get(v, float('inf')):
                distances[v] = new_cost
                previous[v] = u
                heappush(queue, (new_cost, v))
    return None


def k_shortest_paths(g: Adjacency, src: int, dst: int, k: int) -> list[Route]:# yen
    if k <= 0:
        return []
    first = dijkstra(g, src, dst)
    if first is None:
        return []
    accepted = [first]
    seen = {tuple(first[1])}
    candidates = []
    while len(accepted) < k:
        last_path = accepted[-1][1]
        for i in range(len(last_path) - 1):
            root = last_path[:i + 1]
            forbidden = {(p[i], p[i + 1]) for _, p in accepted
                         if len(p) > i + 1 and p[:i + 1] == root}
            spur = dijkstra(g, root[-1], dst, forbidden, root[:-1])
            if spur is None:
                continue
            cost, suffix = spur
            full = tuple(root[:-1] + suffix)
            if full not in seen:
                seen.add(full)
                heappush(candidates, (path_time(g, root) + cost, full))
        if not candidates:
            break
        cost, path = heappop(candidates)
        accepted.append((cost, list(path)))
    return accepted


def bfs(g: Adjacency, src: int, dst: int) -> list[int] | None:# تعداد یال اهمیت دارد 
    if src not in g or dst not in g:
        return None
    queue = deque([src])
    previous = {src: None}
    while queue:
        u = queue.popleft()
        if u == dst:
            return _reconstruct(previous, src, dst)
        for v in g[u]:
            if v not in previous:
                previous[v] = u
                queue.append(v)
    return None


def bridges(g: Adjacency) -> list[tuple[int, int]]:
    # Iterative Tarjan DFS avoids Python's recursion limit on long lines.
    tin, low, parent = {}, {}, {}
    result = []
    timer = 0
    for root in g:
        if root in tin:
            continue
        tin[root] = low[root] = timer
        timer += 1
        parent[root] = None
        stack = [(root, iter(g[root]))]
        while stack:
            u, neighbors = stack[-1]
            v = next(neighbors, None)
            if v is None:
                stack.pop()
                p = parent[u]
                if p is not None:
                    low[p] = min(low[p], low[u])
                    if low[u] > tin[p]:
                        result.append(tuple(sorted((p, u))))
            elif v != parent[u]:
                if v in tin:
                    low[u] = min(low[u], tin[v])
                else:
                    parent[v] = u
                    tin[v] = low[v] = timer
                    timer += 1
                    stack.append((v, iter(g[v])))
    return sorted(result)


def has_loop(path: Sequence[int]) -> bool:
    return len(set(path)) != len(path)
