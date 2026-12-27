"""Ed25519 backend selection: audited library if available, else pure.

Rejection fix: companies will not ship slow non-constant-time prototype
crypto. Prefer `cryptography`, then PyNaCl, then the bundled pure-Python
RFC 8032 implementation (stdlib-only demo fallback, loudly named).
All backends speak the same wire format: 32-byte seed -> (seed, pk),
64-byte signatures, so grants verify across backends.
"""
from . import ed25519 as _pure

try:  # pragma: no cover - depends on deployment
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    from cryptography.exceptions import InvalidSignature
    BACKEND = "cryptography"
except Exception:  # pragma: no cover
    Ed25519PrivateKey = None
    try:
        import nacl.signing as _nacl
        BACKEND = "pynacl"
    except Exception:
        _nacl = None
        BACKEND = "pure-python-prototype"


def backend_name():
    return BACKEND


def is_audited():
    return BACKEND != "pure-python-prototype"


def keypair(seed: bytes):
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    if BACKEND == "cryptography":  # pragma: no cover
        pk = Ed25519PrivateKey.from_private_bytes(seed).public_key()
        from cryptography.hazmat.primitives import serialization
        raw = pk.public_bytes(serialization.Encoding.Raw,
                              serialization.PublicFormat.Raw)
        return seed, raw
    if BACKEND == "pynacl":  # pragma: no cover
        return seed, bytes(_nacl.SigningKey(seed).verify_key)
    return _pure.keypair(seed)


def sign(seed: bytes, msg: bytes) -> bytes:
    if BACKEND == "cryptography":  # pragma: no cover
        return Ed25519PrivateKey.from_private_bytes(seed).sign(msg)
    if BACKEND == "pynacl":  # pragma: no cover
        return _nacl.SigningKey(seed).sign(msg).signature
    return _pure.sign(seed, msg)


def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pk) != 32 or len(sig) != 64:
        return False
    if BACKEND == "cryptography":  # pragma: no cover
        try:
            Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
            return True
        except Exception:
            return False
    if BACKEND == "pynacl":  # pragma: no cover
        try:
            _nacl.VerifyKey(pk).verify(msg, sig)
            return True
        except Exception:
            return False
    return _pure.verify(pk, msg, sig)
