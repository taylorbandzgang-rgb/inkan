"""Canonical IR: hashing and strict JSON (RFC 8785 subset for our types)."""
import hashlib
import json


def canon(obj) -> bytes:
    """Canonical bytes: sorted keys, no floats, no duplicate keys possible."""
    def check(o):
        if isinstance(o, float):
            raise ValueError("floats forbidden in canonical IR")
        if isinstance(o, dict):
            for k, v in o.items():
                if not isinstance(k, str):
                    raise ValueError("non-string key")
                check(v)
        elif isinstance(o, (list, tuple)):
            for v in o:
                check(v)
    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_strict(text: str):
    """Parse JSON rejecting duplicate keys and floats."""
    def no_dupes(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError(f"duplicate key {k!r}")
            d[k] = v
        return d
    def no_float(s):
        raise ValueError("floats forbidden")
    return json.loads(text, object_pairs_hook=no_dupes, parse_float=no_float)
