from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def sign(private_key: Ed25519PrivateKey, digest: bytes) -> bytes:
    return private_key.sign(digest)


def check(public_key: Ed25519PublicKey | None, signature: bytes, digest: bytes) -> bool:
    if public_key is None:
        return False
    try:
        public_key.verify(signature, digest)
    except InvalidSignature:
        return False
    return True
