"""Separate-process driver boundary (P1 rejection fix).

Planner/approver stay in the parent; execution, single-use grant
tracking, revocation state and the audit log live in a child process
that holds NO approver seed -- only the approver public key. A
compromised planner therefore cannot mint grants or write directly:
it can only present {prepared request, grant} and the child
re-derives the plan from policy+args, re-hashes, verifies the exact
grant, logs intent, then executes exactly once.

Protocol: JSON lines on stdin/stdout.
  {"op":"ping"} -> {"ok":true,"pid":N,"policy_hash":...,"log_pk":hex}
  {"op":"commit","prep":{...},"grant":{...}} -> {"ok":true,"result":...}
                                                 | {"ok":false,"error":...}
  {"op":"revoke","target":...} / {"op":"log"} / {"op":"shutdown"}

Run standalone: python3 -m inkan.driver_proc <policy.inkan>
  env INKAN_APPROVER_PK (hex, required), INKAN_LOG_SEED (hex, optional),
      INKAN_SINK (local sink root, optional)
Deploy under a separate OS user for the full boundary; process
separation alone already removes approver-key + driver co-residence.
"""
import json
import os
import subprocess
import sys

from . import crypto
from .parse import parse
from .runtime import Inkan, Denied


class DriverCore:
    """Child-side state. approver_seed is None by construction."""

    def __init__(self, program, approver_pk, log_seed=None,
                 sink_root=None):
        log_seed = log_seed or os.urandom(32)
        _seed, log_pk = crypto.keypair(log_seed)
        self.rt = Inkan(program, approver_seed=None,
                        approver_pk=approver_pk,
                        log_seed=log_seed, log_pk=log_pk,
                        sink_root=sink_root)
        self.log_pk = log_pk

    def handle(self, msg):
        op = msg.get("op")
        if op == "ping":
            return {"ok": True, "pid": os.getpid(),
                    "policy_hash": self.rt.policy_hash,
                    "log_pk": self.log_pk.hex(),
                    "crypto": crypto.backend_name()}
        if op == "commit":
            prep, grant = msg["prep"], msg["grant"]
            # Rebuild pending entry in-child; commit() re-derives the
            # plan from args and re-hashes, so a tampered plan/args
            # pair cannot match the grant hash (I1).
            self.rt.pending[prep["request_id"]] = prep
            try:
                result = self.rt.commit(prep["request_id"], grant)
            except Exception as e:
                self.rt.pending.pop(prep["request_id"], None)
                return {"ok": False, "error": str(e)}
            return {"ok": True, "result": result}
        if op == "revoke":
            self.rt.revoke(msg["target"])
            return {"ok": True}
        if op == "log":
            return {"ok": True, "entries": self.rt.log.entries,
                    "chain_valid": self.rt.log.verify_chain()}
        if op == "shutdown":
            return {"ok": True, "bye": True}
        return {"ok": False, "error": f"unknown op {op!r}"}


def serve(policy_path, approver_pk, log_seed=None, sink_root=None,
          stdin=None, stdout=None):
    with open(policy_path) as f:
        prog = parse(f.read())
    core = DriverCore(prog, approver_pk, log_seed, sink_root)
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            resp = core.handle(json.loads(line))
        except Exception as e:
            resp = {"ok": False, "error": str(e)}
        stdout.write(json.dumps(resp) + "\n")
        stdout.flush()
        if resp.get("bye"):
            break
    return 0


class SeparateDriver:
    """Parent-side client. Spawns the driver child process."""

    def __init__(self, policy_path, approver_pk, sink_root=None,
                 log_seed=None):
        env = dict(os.environ)
        env["INKAN_APPROVER_PK"] = approver_pk.hex()
        if sink_root:
            env["INKAN_SINK"] = sink_root
        if log_seed:
            env["INKAN_LOG_SEED"] = log_seed.hex()
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "inkan.driver_proc", policy_path],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            text=True, env=env)
        self.pid = self.proc.pid
        self.info = self._call({"op": "ping"})

    def _call(self, msg):
        self.proc.stdin.write(json.dumps(msg) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise Denied("driver process exited")
        return json.loads(line)

    def commit(self, prep, grant):
        # rule tuples -> JSON lists are fine: commit reads dict fields
        resp = self._call({"op": "commit", "prep": prep, "grant": grant})
        if not resp.get("ok"):
            raise Denied(resp.get("error", "driver denied"))
        return resp["result"]

    def revoke(self, target):
        return self._call({"op": "revoke", "target": target})

    def log(self):
        return self._call({"op": "log"})

    def close(self):
        try:
            self._call({"op": "shutdown"})
        except Exception:
            pass
        self.proc.wait(timeout=10)
        for stream in (self.proc.stdin, self.proc.stdout):
            try:
                stream.close()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def main(argv=None):
    argv = argv or sys.argv[1:]
    if len(argv) != 1 or not os.environ.get("INKAN_APPROVER_PK"):
        print("usage: INKAN_APPROVER_PK=<hex> python3 -m "
              "inkan.driver_proc <policy.inkan>", file=sys.stderr)
        return 2
    log_seed = os.environ.get("INKAN_LOG_SEED")
    return serve(argv[0],
                 bytes.fromhex(os.environ["INKAN_APPROVER_PK"]),
                 bytes.fromhex(log_seed) if log_seed else None,
                 os.environ.get("INKAN_SINK"))


if __name__ == "__main__":
    raise SystemExit(main())
