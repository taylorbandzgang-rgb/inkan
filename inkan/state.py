"""Persistent safety state: append-only, hash-chained, fsynced.

Blocker closed (PDOGE-WALLET-REVIEW #3): used grants, rate limits,
revocations, aggregate exposure, signer nonces and the audit log
were in-memory, so a restart reset replay protection. This store
journals every safety mutation before the action it guards, fsyncs
file and directory, and fails closed on any corruption, truncation,
symlink, or policy mismatch. It holds no keys and no funds.

Journal record: {seq, type, data, prev, hash} one canonical JSON
line each; hash = sha256(canon(record without hash)). Loading
re-verifies the whole chain -- a tampered or torn journal refuses
to open rather than silently resetting safety state.
"""
import os
import stat

from .ir import canon, load_strict, sha256_hex


class StateError(Exception):
    pass


class StateStore:
    def __init__(self, path):
        self.path = path
        self.records = []
        self._load()

    # -- open / verify -------------------------------------------------
    def _load(self):
        parent = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(parent, mode=0o700, exist_ok=True)
        if os.path.islink(self.path):
            raise StateError(f"state journal is a symlink: {self.path}")
        if not os.path.exists(self.path):
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY,
                         0o600)
            os.close(fd)
            self._fsync_dir(parent)
            return
        st = os.stat(self.path)
        if not stat.S_ISREG(st.st_mode):
            raise StateError(f"state journal is not a regular file: "
                             f"{self.path}")
        if st.st_mode & 0o077:
            raise StateError(
                f"state journal {self.path} is group/world accessible "
                f"(mode {oct(st.st_mode & 0o777)}); chmod 600 it -- "
                f"refusing to open (fail closed)")
        with open(self.path, "rb") as f:
            raw = f.read()
        if not raw:
            return
        if not raw.endswith(b"\n"):
            raise StateError("state journal truncated (no final "
                             "newline); refusing to open (fail closed)")
        prev = "0" * 64
        for i, line in enumerate(raw.decode("utf-8").splitlines()):
            try:
                rec = load_strict(line)
            except Exception as e:
                raise StateError(f"state journal line {i} corrupt: {e}; "
                                 f"refusing to open (fail closed)")
            if set(rec) != {"seq", "type", "data", "prev", "hash"} \
                    or rec["seq"] != i or rec["prev"] != prev:
                raise StateError(f"state journal chain broken at line "
                                 f"{i}; refusing to open (fail closed)")
            body = {k: v for k, v in rec.items() if k != "hash"}
            if sha256_hex(canon(body)) != rec["hash"]:
                raise StateError(f"state journal hash mismatch at line "
                                 f"{i}; refusing to open (fail closed)")
            prev = rec["hash"]
            self.records.append(rec)

    def _fsync_dir(self, parent):
        fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    # -- append ---------------------------------------------------------
    def append(self, typ, data):
        rec = {"seq": len(self.records), "type": typ, "data": data,
               "prev": self.records[-1]["hash"] if self.records
               else "0" * 64}
        rec["hash"] = sha256_hex(canon(rec))
        line = canon(rec) + b"\n"
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        self._fsync_dir(os.path.dirname(os.path.abspath(self.path)))
        self.records.append(rec)
        return rec

    # -- views ----------------------------------------------------------
    def events(self, typ):
        return [r["data"] for r in self.records if r["type"] == typ]

    def snapshot(self, policy_hash):
        """Reconstruct safety state; policy mismatch fails closed."""
        inits = self.events("init")
        if not inits:
            if self.records:
                raise StateError("state journal has records but no "
                                 "init; refusing (fail closed)")
            self.append("init", {"policy_hash": policy_hash})
            inits = [{"policy_hash": policy_hash}]
        if inits[0].get("policy_hash") != policy_hash:
            raise StateError(
                "state journal belongs to a different policy "
                f"({inits[0].get('policy_hash')[:12]}... != "
                f"{policy_hash[:12]}...); policy change voids state, "
                "start a fresh journal deliberately (fail closed)")
        return {
            "log_entries": self.events("log"),
            "used_grants": set(self.events("used_grant")),
            "revoked": set(self.events("revoke")),
            "rate": [(d["key"], d["time"])
                     for d in self.events("rate_hit")],
            "exposure": [(d["time"], d["amount"])
                         for d in self.events("exposure")],
            "signer_nonces": self.events("signer_nonce"),
        }
