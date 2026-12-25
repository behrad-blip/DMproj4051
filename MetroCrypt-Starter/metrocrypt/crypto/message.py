import os
from struct import pack

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


MESSAGE_ID_BYTES = 16
NONCE_BYTES = 12
TAG_BYTES = 16
KEY_BYTES = 32
HKDF_INFO = b"MetroCrypt/v1"


class MessageError(ValueError):
    """The encrypted message cannot be authenticated or decoded."""


class MessageTextError(MessageError):
    """The authenticated plaintext violates the message text format."""


def derive_key(my_private: X25519PrivateKey, peer_public: X25519PublicKey, msg_id: bytes) -> bytes:
    """Make the 32-byte message key from the X25519 shared secret using HKDF-SHA256."""
    if not isinstance(msg_id, bytes) or len(msg_id) != MESSAGE_ID_BYTES:
        raise ValueError("msg_id must be exactly 16 bytes")
    shared_secret = my_private.exchange(peer_public)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=KEY_BYTES,
        salt=msg_id,
        info=HKDF_INFO,
    )
    return hkdf.derive(shared_secret)


def associated_data(msg_id: bytes, a: int, b: int) -> bytes:
    """Build the 20-byte AAD: msg_id followed by the two station codes (>HH)."""
    return msg_id + pack(">HH", a, b)


def seal(key: bytes, message: str, aad: bytes) -> tuple[bytes, bytes, bytes]:
    """Encrypt the text with AES-256-GCM. Return (nonce, ciphertext, tag)."""
    if len(key) != KEY_BYTES:
        raise ValueError("key must be exactly 32 bytes")
    plain_bytes = message.encode("utf-8")
    nonce = os.urandom(NONCE_BYTES)
    sealed = AESGCM(key).encrypt(nonce, plain_bytes, aad)
    ciphertext = sealed[:-TAG_BYTES]
    tag = sealed[-TAG_BYTES:]
    return nonce, ciphertext, tag


def open_message(key: bytes, nonce: bytes, c: bytes, tag: bytes, aad: bytes) -> str:
    """Authenticate and decrypt a message. Raise MessageError if anything was changed."""
    if len(key) != KEY_BYTES:
        raise MessageError("key must be exactly 32 bytes")
    if len(nonce) != NONCE_BYTES:
        raise MessageError("nonce must be exactly 12 bytes")
    if len(tag) != TAG_BYTES:
        raise MessageError("tag must be exactly 16 bytes")

    # The authentication check happens first. Only then do we read the text.
    try:
        plain_bytes = AESGCM(key).decrypt(nonce, c + tag, aad)
    except InvalidTag as error:
        raise MessageError("message authentication failed") from error

    try:
        return plain_bytes.decode("utf-8")
    except UnicodeDecodeError as error:
        raise MessageTextError("authenticated message is not valid UTF-8") from error
