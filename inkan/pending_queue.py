"""Operator pending-approval queue over a private directory (P0).

The MCP server and the operator run in different terminals. When an
`ask` action arrives, the server writes one request file here and
returns pending_approval (nothing written); the operator lists and
decides from a second shell with `inkan pending ...`; a watcher in
the server process then commits (approve) or discards (reject/expire).

Security shape:
- This directory is the operator channel. It is never exposed over
  MCP: there is still no approve tool for the agent to call.
- Directory is created 0700 and refused if group/other-writable;
  files are 0600, create-only (a decision cannot be overwritten).
- Request ids are validated as 32 hex chars before any path is built,
  so an operator-CLI argument cannot traverse out of the queue.
- A decision only counts while the server that queued the request is
  alive to commit it; stale requests are labelled, not silently
  "approved" into the void.
Production: run the queue directory under the operator's OS user,
unwritable by the agent/host user. Same-user is a prototype limit.
"""
import json
import os
import re
import time

_RID = re.compile(r"^[0-9a-f]{32}$")


def default_queue_dir():
    env = os.environ.get("INKAN_PENDING_DIR")
    if env:
        return env
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser(
        "~/.local/state")
    return os.path.join(base, "inkan", "pending")


def _check_rid(request_id):
    if not _RID.match(str(request_id)):
        raise ValueError(f"bad request id {request_id!r} "
                         f"(expected 32 hex chars from `inkan pending list`)")
    return str(request_id)


def _write_exclusive(path, payload):
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(payload, f, sort_keys=True, indent=1)
        f.write("\n")


def _read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


class PendingQueue:
    def __init__(self, directory=None):
        self.dir = os.path.expanduser(directory or default_queue_dir())

    # -- setup ---------------------------------------------------------
    def ensure(self):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        mode = os.stat(self.dir).st_mode & 0o777
        if mode & 0o022:
            raise ValueError(
                f"pending queue dir {self.dir} is group/other-writable "
                f"(mode {mode:03o}); fix: chmod 700 {self.dir}")
        return self.dir

    def _req_path(self, rid):
        return os.path.join(self.dir, f"{_check_rid(rid)}.request.json")

    def _dec_path(self, rid):
        return os.path.join(self.dir, f"{_check_rid(rid)}.decision.json")

    # -- server side ---------------------------------------------------
    def enqueue(self, request_id, *, action, principal, rendered,
                expires_at, created_at=None):
        self.ensure()
        payload = {
            "request_id": _check_rid(request_id),
            "action": action,
            "principal": principal,
            "rendered": rendered,
            "created_at": created_at or time.time(),
            "expires_at": expires_at,
            "server_pid": os.getpid(),
        }
        _write_exclusive(self._req_path(request_id), payload)
        return payload

    def wait_decision(self, request_id, timeout, poll=0.05):
        """Block until operator decides or timeout. -> True/False/None.
        Consumes (removes) request+decision files either way."""
        deadline = time.time() + max(0.0, timeout)
        dec_path = self._dec_path(request_id)
        while True:
            if os.path.exists(dec_path):
                try:
                    decision = _read_json(dec_path)
                except (OSError, ValueError):
                    decision = {}
                self.cleanup(request_id)
                if decision.get("request_id") != request_id:
                    return None
                return decision.get("decision") == "approve"
            if time.time() >= deadline:
                self.cleanup(request_id)
                return None
            time.sleep(min(poll, max(0.0, deadline - time.time())))

    def cleanup(self, request_id):
        for path in (self._req_path(request_id),
                     self._dec_path(request_id)):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass

    # -- operator side -------------------------------------------------
    def list_requests(self, now=None):
        now = time.time() if now is None else now
        if not os.path.isdir(self.dir):
            return []
        out = []
        for name in sorted(os.listdir(self.dir)):
            if not name.endswith(".request.json"):
                continue
            try:
                req = _read_json(os.path.join(self.dir, name))
            except (OSError, ValueError):
                continue
            req = dict(req)
            req["expired"] = now > float(req.get("expires_at", 0))
            req["expires_in_s"] = max(
                0, int(float(req.get("expires_at", now)) - now))
            pid = req.get("server_pid")
            req["server_alive"] = _pid_alive(pid)
            req["decided"] = os.path.exists(
                self._dec_path(req["request_id"])) \
                if _RID.match(str(req.get("request_id", ""))) else False
            out.append(req)
        out.sort(key=lambda r: r.get("created_at", 0))
        return out

    def get(self, request_id):
        path = self._req_path(request_id)
        if not os.path.exists(path):
            raise ValueError(
                f"no pending request {request_id} in {self.dir} "
                f"(already decided, expired, or server exited)")
        req = _read_json(path)
        now = time.time()
        req["expired"] = now > float(req.get("expires_at", 0))
        req["expires_in_s"] = max(
            0, int(float(req.get("expires_at", now)) - now))
        req["server_alive"] = _pid_alive(req.get("server_pid"))
        return req

    def decide(self, request_id, approve, now=None):
        """Record an operator decision, create-only. Refuses stale,
        expired, already-decided, or dead-server requests."""
        now = time.time() if now is None else now
        req = self.get(request_id)
        if req["expired"]:
            raise ValueError(
                f"request {request_id} expired; nothing was written. "
                f"Ask the agent to re-request if still wanted")
        if not req["server_alive"]:
            raise ValueError(
                f"request {request_id}: queuing server (pid "
                f"{req.get('server_pid')}) is not running, so a "
                f"decision cannot commit anything; nothing was written")
        payload = {"request_id": request_id,
                   "decision": "approve" if approve else "reject",
                   "decided_at": now}
        try:
            _write_exclusive(self._dec_path(request_id), payload)
        except FileExistsError:
            raise ValueError(
                f"request {request_id} already decided; decisions "
                f"cannot be overwritten") from None
        return payload


def _pid_alive(pid):
    if not isinstance(pid, int) or pid <= 0:
        return False
    if pid == os.getpid():
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, owned by someone else
    except OSError:
        return False
    return True
