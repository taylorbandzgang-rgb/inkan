"""Key generation + seed loading (usability P0/P1).

Before: approver/log seeds were ephemeral per process unless an
undocumented env hex was set, so a restart silently voided grants
and broke log continuity, and there was no keygen at all.

Now: `inkan keygen` writes seed files 0600 (+ public keys), the
server loads them via --approver-seed-file/--log-seed-file or
INKAN_APPROVER_SEED_FILE / INKAN_LOG_SEED_FILE, and falling back to
ephemeral keys prints a loud warning instead of staying silent.

Seeds are never printed. Public keys are printed so the operator can
pin them in policy / driver config.
"""
import os

from . import crypto


def default_key_dir():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser(
        "~/.config")
    return os.path.join(base, "inkan", "keys")


def _write(path, text, mode, force):
    flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if force else os.O_EXCL)
    fd = os.open(path, flags, mode)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, mode)


def generate_key_files(directory=None, force=False):
    """Create approver/log seed+pub files. Refuses overwrite unless
    force. -> dict of paths + public key hex (never seed values)."""
    directory = os.path.expanduser(directory or default_key_dir())
    os.makedirs(directory, mode=0o700, exist_ok=True)
    out = {"dir": directory}
    # Check all targets first so a refusal writes nothing.
    names = ("approver.seed", "approver.pub", "log.seed", "log.pub")
    if not force:
        existing = [n for n in names
                    if os.path.exists(os.path.join(directory, n))]
        if existing:
            raise ValueError(
                f"refusing to overwrite existing key files in "
                f"{directory}: {', '.join(existing)} "
                f"(use --force only if rotating; old grants/log "
                f"heads will not verify under new keys)")
    for role in ("approver", "log"):
        seed = os.urandom(32)
        _seed, pk = crypto.keypair(seed)
        seed_path = os.path.join(directory, f"{role}.seed")
        pub_path = os.path.join(directory, f"{role}.pub")
        _write(seed_path, seed.hex() + "\n", 0o600, force)
        _write(pub_path, pk.hex() + "\n", 0o644, force)
        out[f"{role}_seed_file"] = seed_path
        out[f"{role}_pub_file"] = pub_path
        out[f"{role}_pub"] = pk.hex()
    return out


def load_seed(role, seed_file=None):
    """-> (seed_bytes, source) or (None, 'ephemeral').

    Precedence: explicit file > INKAN_<ROLE>_SEED_FILE >
    INKAN_<ROLE>_SEED (hex) > ephemeral (caller must warn)."""
    env_file = os.environ.get(f"INKAN_{role.upper()}_SEED_FILE")
    path = seed_file or env_file
    if path:
        path = os.path.expanduser(path)
        mode = os.stat(path).st_mode & 0o777
        if mode & 0o077:
            raise ValueError(
                f"{role} seed file {path} is readable by group/other "
                f"(mode {mode:03o}); fix: chmod 600 {path}")
        with open(path, encoding="utf-8") as f:
            text = f.read().strip()
        return _parse_seed(text, f"{role} seed file {path}"), path
    env_hex = os.environ.get(f"INKAN_{role.upper()}_SEED")
    if env_hex:
        return _parse_seed(env_hex.strip(),
                           f"INKAN_{role.upper()}_SEED"), "env"
    return None, "ephemeral"


def _parse_seed(text, where):
    try:
        seed = bytes.fromhex(text)
    except ValueError:
        raise ValueError(f"{where}: not hex; expected 64 hex chars "
                         f"(32-byte seed from `inkan keygen`)") from None
    if len(seed) != 32:
        raise ValueError(f"{where}: seed is {len(seed)} bytes, "
                         f"expected 32 (64 hex chars)")
    return seed
