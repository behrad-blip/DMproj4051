import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from string import hexdigits

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey


RAW_KEY_BYTES = 32
MIN_STATION_CODE = 1
MAX_STATION_CODE = 65534  # 0 means "no station" and 65535 (END) ends a route


@dataclass(frozen=True)
class EndpointKeys:
    exchange: X25519PrivateKey = field(repr=False)
    signing: Ed25519PrivateKey = field(repr=False)

    @classmethod
    def generate(cls) -> "EndpointKeys":
        # Two independent key pairs: one for key agreement, one for signing.
        return cls(exchange=X25519PrivateKey.generate(), signing=Ed25519PrivateKey.generate())


@dataclass(frozen=True)
class PublicEndpoint:
    exchange: X25519PublicKey
    signing: Ed25519PublicKey


@dataclass(frozen=True)
class PublicDirectory:
    ali: PublicEndpoint
    mohsen: PublicEndpoint
    stations: Mapping[int, Ed25519PublicKey]
    control: Ed25519PublicKey


@dataclass(frozen=True)
class Keys:
    ali: EndpointKeys = field(repr=False)
    mohsen: EndpointKeys = field(repr=False)
    stations: Mapping[int, Ed25519PrivateKey] = field(repr=False)
    control: Ed25519PrivateKey = field(repr=False)
    public: PublicDirectory


def _check_station_code(code: int) -> int:
    """Accept only real integers between 1 and 65534."""
    is_integer = isinstance(code, int) and not isinstance(code, bool)
    if not is_integer or not MIN_STATION_CODE <= code <= MAX_STATION_CODE:
        raise ValueError(f"invalid station code: {code!r}")
    return code


def _public_endpoint(keys: EndpointKeys) -> PublicEndpoint:
    return PublicEndpoint(
        exchange=keys.exchange.public_key(),
        signing=keys.signing.public_key(),
    )


def generate_keys(stations: Iterable[int], public_path: str | Path | None = None) -> Keys:
    """Create all private keys and the public directory. Optionally save the directory."""
    station_keys = {}
    for code in stations:
        station_keys[_check_station_code(code)] = Ed25519PrivateKey.generate()

    ali = EndpointKeys.generate()
    mohsen = EndpointKeys.generate()
    control = Ed25519PrivateKey.generate()

    directory = PublicDirectory(
        ali=_public_endpoint(ali),
        mohsen=_public_endpoint(mohsen),
        stations={code: key.public_key() for code, key in station_keys.items()},
        control=control.public_key(),
    )
    if public_path is not None:
        save_public_keys(directory, public_path)
    return Keys(ali=ali, mohsen=mohsen, stations=station_keys, control=control, public=directory)


def _raw_hex(public_key: X25519PublicKey | Ed25519PublicKey) -> str:
    return public_key.public_bytes_raw().hex()


def save_public_keys(directory: PublicDirectory, path: str | Path) -> None:
    """Write only public keys, as hex text, to a JSON file."""
    data = {
        "ali": {"x25519": _raw_hex(directory.ali.exchange), "ed25519": _raw_hex(directory.ali.signing)},
        "mohsen": {"x25519": _raw_hex(directory.mohsen.exchange), "ed25519": _raw_hex(directory.mohsen.signing)},
        "stations": {str(code): _raw_hex(key) for code, key in directory.stations.items()},
        "control": _raw_hex(directory.control),
    }
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def _decode_raw_key(text: object, name: str) -> bytes:
    """Turn a 64-character hex string into 32 raw bytes."""
    if not isinstance(text, str):
        raise ValueError(f"{name}: key must be a hex string")
    if len(text) != RAW_KEY_BYTES * 2 or any(ch not in hexdigits for ch in text):
        raise ValueError(f"{name}: key must be {RAW_KEY_BYTES * 2} hex characters")
    return bytes.fromhex(text)


def _load_endpoint(section: object, name: str) -> PublicEndpoint:
    if not isinstance(section, dict) or set(section) != {"x25519", "ed25519"}:
        raise ValueError(f"{name}: expected the fields x25519 and ed25519")
    return PublicEndpoint(
        exchange=X25519PublicKey.from_public_bytes(_decode_raw_key(section["x25519"], f"{name}.x25519")),
        signing=Ed25519PublicKey.from_public_bytes(_decode_raw_key(section["ed25519"], f"{name}.ed25519")),
    )


def load_public_keys(path: str | Path) -> PublicDirectory:
    """Read and validate a public key directory file."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as error:
        raise ValueError(f"cannot read public key file: {error}") from error
    if not isinstance(data, dict) or set(data) != {"ali", "mohsen", "stations", "control"}:
        raise ValueError("public key file must contain ali, mohsen, stations and control")
    if not isinstance(data["stations"], dict):
        raise ValueError("stations must be an object")

    stations = {}
    for text_code, hex_key in data["stations"].items():
        if not (text_code.isascii() and text_code.isdigit()):
            raise ValueError(f"station code must be a decimal string: {text_code!r}")
        code = _check_station_code(int(text_code))
        stations[code] = Ed25519PublicKey.from_public_bytes(_decode_raw_key(hex_key, f"stations.{text_code}"))

    return PublicDirectory(
        ali=_load_endpoint(data["ali"], "ali"),
        mohsen=_load_endpoint(data["mohsen"], "mohsen"),
        stations=stations,
        control=Ed25519PublicKey.from_public_bytes(_decode_raw_key(data["control"], "control")),
    )
