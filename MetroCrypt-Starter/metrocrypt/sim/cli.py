import argparse
import sys

from ..crypto.keys import generate_keys, save_public_keys
from ..crypto.schnorr_toy import ToySigner, diffie_hellman, verify, verify_equation
from ..metro.graph import DEFAULT_MAP, DEFAULT_TRANSFER_SECONDS, Graph, load_graph
from .scenarios import SCENARIOS, simulate
from .verifier import REJECTED, Report


def _print_report(report: Report, g: Graph) -> None:
    def show(path):
        return " -> ".join(g.stations[c].label if c in g.stations else str(c) for c in path)

    print(f"Status : {report.status}")
    if report.path:
        print(f"Path : {show(report.path)}")

    if report.status == REJECTED:
        print("Errors : " + ", ".join(map(str, report.errors)))
        if report.first_bad_record is not None:
            print(f"first affected record: {report.first_bad_record}")
        print(f"Findings : {len(report.errors)}")
        return

    c = report.comparison
    print(f"Best path : {show(c.best_path)}")
    print(f"D* = {c.best} s")
    print(f"D = {c.distance} s")
    print(f"delta = {c.delta:+d} s")
    print("ratio = " + ("n/a" if c.ratio is None else f"{c.ratio:.3f}"))
    print("rank = " + ("not in the first k" if c.rank is None else str(c.rank)))
    print(f"elapsed = {c.elapsed} s")
    print(f"elapsed - D = {c.delay:+d} s")
    if c.loop:
        print("Warning: loop (a station is repeated)")
    if c.delay > 0:
        print(f"Warning: delay of {c.delay} s")
    print(f"Message : {report.message}")


def _run_toy() -> None:
    print("Diffie-Hellman:", diffie_hellman(23, 5, 6, 15))
    print("Schnorr equation:", verify_equation(23, 11, 2, 8, 9, 4, 6))
    signer = ToySigner(3)
    for i in range(3):
        message = f"sample {i}".encode()
        signature = signer.sign(message)
        print("Signature:", signature, verify(signer.public, message, signature))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="MetroCrypt travel passport")
    parser.add_argument("--graph", default=DEFAULT_MAP)
    parser.add_argument("--from", dest="source")
    parser.add_argument("--to", dest="target")
    parser.add_argument("--message", default="Hello, Mohsen.")
    parser.add_argument("--scenario", choices=SCENARIOS, default="normal")
    parser.add_argument("--tolerance", type=int, default=1)
    parser.add_argument("--k", type=int, default=10)
    parser.add_argument("--transfer-seconds", type=int, default=DEFAULT_TRANSFER_SECONDS)
    parser.add_argument("--close-edge", nargs=2, metavar=("A", "B"))
    parser.add_argument("--list-stations", action="store_true")
    parser.add_argument("--public-keys")
    parser.add_argument("--passport-json")
    parser.add_argument("--toy", action="store_true")
    args = parser.parse_args(argv)

    try:
        if args.toy:
            _run_toy()
            return 0
        g = load_graph(args.graph, transfer_seconds=args.transfer_seconds)
        if args.list_stations:
            for code, station in g.stations.items():
                print(f"{code}: {station.label}")
            return 0
        if args.source is None or args.target is None:
            raise ValueError("--from and --to are required")
        source, target = g.resolve(args.source), g.resolve(args.target)
        close_edge = None
        if args.close_edge:
            close_edge = tuple(g.resolve(value) for value in args.close_edge)

        keys = generate_keys(g)
        if args.public_keys:
            save_public_keys(keys.public, args.public_keys)

        code = 0
        for report in simulate(g, keys, source, target, args.message, args.scenario,
                               k=args.k, tolerance=args.tolerance, close_edge=close_edge,
                               passport_json=args.passport_json):
            _print_report(report, g)
            if report.status == REJECTED:
                code = 1
        return code
    except NotImplementedError:
        print("Error: the toy Schnorr module is not implemented yet", file=sys.stderr)
        return 2
    except (ValueError, OSError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
