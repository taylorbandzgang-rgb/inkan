"""Safe local driver stubs: GitHub + Email (no network, ever).

Rejection fix: "no drivers" -- but a prototype must not send real mail
or post to real repos. These drivers perform the exact approved plan
against a local sink directory (create-only files), so the whole
approval path is exercisable end to end. Swapping in a live driver
means replacing `execute` with an API call that sends exactly the
plan fields -- the grant/policy/log checks in runtime.py do not move.
Secrets are referenced by env-var name in policy only; stubs never
read them.
"""
import json
import os
import re
import uuid


class DriverDenied(Exception):
    pass


def _sink_write(root, prefix, payload):
    """Create-only JSON record under root; returns path. No overwrite."""
    os.makedirs(root, exist_ok=True)
    name = f"{prefix}-{uuid.uuid4().hex[:16]}.json"
    path = os.path.join(root, name)
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(payload, f, sort_keys=True, indent=1)
    return path


_REPO = re.compile(r"^[\w.-]+/[\w.-]+$")


class GitHubDriver:
    """Local sink for GitHub writes. resource path = 'owner/repo' or a
    local sink dir when path contains os.sep / is absolute in tests:
    sink root is <path> if it looks like a directory path, else
    $INKAN_SINK/github/<owner>__<repo> (default ./.inkan-sink)."""

    def __init__(self, sink_root=None):
        self.sink_root = sink_root
        self.records = []

    def _root(self, resource_path):
        if self.sink_root:
            return self.sink_root
        if os.sep in resource_path and not _REPO.match(resource_path):
            return resource_path
        base = os.environ.get("INKAN_SINK", ".inkan-sink")
        return os.path.join(base, "github",
                            resource_path.replace("/", "__"))

    def execute(self, resource, op, args):
        repo = resource["path"]
        if op == "create_issue":
            payload = {"driver": "github-local-sink", "op": op,
                       "repo": repo,
                       "title": args.get("title") or args.get("arg1", ""),
                       "body": args.get("body") or args.get("arg2", "")}
        elif op == "comment":
            payload = {"driver": "github-local-sink", "op": op,
                       "repo": repo,
                       "issue": args.get("issue") or args.get("arg0", ""),
                       "body": args.get("body") or args.get("arg1", "")}
        elif op in ("create_draft", "publish"):
            payload = {"driver": "github-local-sink", "op": op,
                       "repo": repo,
                       "title": args.get("title") or args.get("arg1", ""),
                       "body": args.get("body") or args.get("arg2", "")}
        else:
            raise DriverDenied(f"github driver has no op {op}")
        path = _sink_write(self._root(repo), op, payload)
        payload = dict(payload, sink_path=path, live=False)
        self.records.append(payload)
        return payload


class EmailDriver:
    """Local sink for email writes (.eml-shaped JSON records)."""

    def __init__(self, sink_root=None):
        self.sink_root = sink_root
        self.records = []

    def _root(self, resource_path):
        if self.sink_root:
            return self.sink_root
        if resource_path.startswith(("/", ".")):
            return resource_path
        base = os.environ.get("INKAN_SINK", ".inkan-sink")
        return os.path.join(base, "email")

    def execute(self, resource, op, args):
        if op not in ("send", "draft"):
            raise DriverDenied(f"email driver has no op {op}")
        payload = {"driver": "email-local-sink", "op": op,
                   "to": args.get("to") or args.get("arg0", ""),
                   "subject": args.get("subject", ""),
                   "body": args.get("body") or args.get("arg1", "")}
        path = _sink_write(self._root(resource["path"]), op, payload)
        payload = dict(payload, sink_path=path, live=False)
        self.records.append(payload)
        return payload


class SocialDriver:
    """Local sink for social posts (no network, ever)."""

    def __init__(self, sink_root=None):
        self.sink_root = sink_root
        self.records = []

    def _root(self, resource_path):
        if self.sink_root:
            return self.sink_root
        if resource_path.startswith(("/", ".")):
            return resource_path
        base = os.environ.get("INKAN_SINK", ".inkan-sink")
        return os.path.join(base, "social")

    def execute(self, resource, op, args):
        if op not in ("post", "draft"):
            raise DriverDenied(f"social driver has no op {op}")
        payload = {"driver": "social-local-sink", "op": op,
                   "channel": args.get("channel") or args.get("arg0", ""),
                   "text": args.get("text") or args.get("arg1", "")}
        path = _sink_write(self._root(resource["path"]), op, payload)
        payload = dict(payload, sink_path=path, live=False)
        self.records.append(payload)
        return payload


_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
_AMOUNT = re.compile(r"^(0|[1-9][0-9]*)(\.[0-9]{1,18})?$")
# Mixed case is real (pBTC); policy types still pin the exact symbol.
_TOKEN = re.compile(r"^[A-Za-z][A-Za-z0-9]{0,15}$")
_CHAIN = re.compile(r"^[1-9][0-9]{0,18}$")


def validate_wallet_args(op, args):
    """Fail closed on wallet plan fields. Returns error string or None.

    Shared by planner (prepare/commit rebuild) and driver (defense in
    depth). Amounts are plain positive decimals only: no sign, no
    exponent, no 'unlimited', no hex -- the shapes drainers use to
    smuggle a bigger approval past a human-readable screen.
    """
    if op not in ("quote", "send", "approve"):
        return f"wallet driver has no op {op}"
    target_key = "spender" if op == "approve" else "to"
    target = str(args.get(target_key, ""))
    if not _ADDRESS.match(target):
        return (f"wallet {target_key}={target!r} is not a "
                f"0x + 40-hex address")
    token = str(args.get("token", ""))
    if not _TOKEN.match(token):
        return f"wallet token={token!r} is not a plain token symbol"
    amount = str(args.get("amount", ""))
    if not _AMOUNT.match(amount) or float(amount) <= 0:
        return (f"wallet amount={amount!r} is not a positive plain "
                f"decimal (no sign/exponent/unlimited)")
    # Optional chain/contract selectors, when a policy declares them,
    # are validated here too -- never silently ignored. (PDOGE proof:
    # chain 42069 + pBTC contract are bound into the grant hash; the
    # driver must not record a plan it cannot attribute to a chain.)
    if "chain" in args and not _CHAIN.match(str(args["chain"])):
        return f"wallet chain={args['chain']!r} is not a plain chain id"
    if "contract" in args and not _ADDRESS.match(str(args["contract"])):
        return (f"wallet contract={args['contract']!r} is not a "
                f"0x + 40-hex address")
    return None


class WalletDriver:
    """Local sink for wallet writes. Holds NO seed, NO private key,
    NO funds; makes NO network call. Records the exact approved plan
    (quote/send/approve) as a create-only JSON file, live=False.

    A live signer gate replaces execute() with a signer that shows
    the exact recipient/token/amount on a trusted display and signs
    only the approved plan hash -- the seed still never enters the
    agent process. That swap needs outside review; see WALLET-GATE.md.
    """

    def __init__(self, sink_root=None):
        self.sink_root = sink_root
        self.records = []

    def _root(self, resource_path):
        if self.sink_root:
            return self.sink_root
        if resource_path.startswith(("/", ".")):
            return resource_path
        base = os.environ.get("INKAN_SINK", ".inkan-sink")
        return os.path.join(base, "wallet")

    def execute(self, resource, op, args, context=None):
        err = validate_wallet_args(op, args)
        if err:
            raise DriverDenied(err)
        payload = {"driver": "wallet-local-sink", "op": op,
                   "chain": args.get("chain"),
                   "contract": args.get("contract"),
                   "to": args.get("to"), "spender": args.get("spender"),
                   "token": args.get("token"),
                   "amount": str(args.get("amount")),
                   "funds_moved": 0, "keys_held": False,
                   "network": False}
        payload = {k: v for k, v in payload.items() if v is not None}
        path = _sink_write(self._root(resource["path"]), op, payload)
        payload = dict(payload, sink_path=path, live=False)
        self.records.append(payload)
        return payload


class LocalRecordDriver:
    """Generic create-only record driver for autogen'd unknown tools:
    performs the approved plan into a local sink instead of calling
    the upstream tool. Honest placeholder until a real driver lands."""

    def __init__(self, sink_root=None):
        self.sink_root = sink_root
        self.records = []

    def execute(self, resource, op, args):
        if op != "record":
            raise DriverDenied(f"local driver has no op {op}")
        root = self.sink_root or resource["path"]
        payload = {"driver": "local-record-sink", "op": op,
                   "args": {k: str(v) for k, v in args.items()}}
        path = _sink_write(root, "record", payload)
        payload = dict(payload, sink_path=path, live=False)
        self.records.append(payload)
        return payload


# -- driver readiness ---------------------------------------------------
# Complaint fix: "drivers missing" -- say exactly what each driver can
# do today, whether its sink is writable, and the one live-swap step.
# Secret *values* are never read; only env-var names from policy are
# checked for presence.

_DRIVER_OPS = {
    "GitHubDriver": ("create_issue", "comment", "create_draft", "publish"),
    "EmailDriver": ("send", "draft"),
    "SocialDriver": ("post", "draft"),
    "WalletDriver": ("quote", "send", "approve"),
    "LocalRecordDriver": ("record",),
}

_LIVE_SWAP = {
    "GitHubDriver": "replace execute() body with GitHub API call sending exactly plan fields; token from env name in policy",
    "EmailDriver": "replace execute() body with SMTP/API send of exactly plan fields; secret from env name in policy",
    "SocialDriver": "replace execute() body with platform API post of exactly plan fields",
    "WalletDriver": "replace execute() with a signer gate: trusted display of exact recipient/token/amount, sign only the approved plan hash, seed never in the agent process; outside review required before any real funds",
    "LocalRecordDriver": "placeholder: implement a real driver for this resource kind, or keep local-record sink",
}


def driver_readiness(driver, resource):
    """Readiness dict for one driver+resource. No network, no secrets."""
    name = type(driver).__name__
    root = None
    try:
        root = driver._root(resource["path"]) if hasattr(driver, "_root") \
            else (driver.sink_root or resource["path"])
    except Exception:
        root = None
    sink_writable = None
    if root:
        probe = root
        while probe and not os.path.exists(probe):
            probe = os.path.dirname(probe) or "."
        sink_writable = bool(probe and os.access(probe, os.W_OK))
    secret_env = resource.get("secret")
    path = resource["path"]
    return {
        "driver": name,
        "resource_kind": resource["kind"],
        "ops": list(_DRIVER_OPS.get(name, ())),
        "live": False,
        "mode": "local-sink (no network)",
        "path": path,
        "path_exists": os.path.exists(path),
        "sink_root": root,
        "sink_exists": bool(root and os.path.exists(root)),
        "sink_writable": sink_writable,
        "writable": sink_writable,
        "secret_env_name": secret_env,
        "secret_env_present": (secret_env in os.environ)
        if secret_env else None,
        # "ready" = demo can run; it never means production/live.
        "ready": sink_writable is not False,
        "verdict": "demo-ready, not production (local sink, not live)",
        "not_wired": name in ("LocalRecordDriver", "WalletDriver"),
        "live_swap_step": _LIVE_SWAP.get(name, "implement execute()"),
    }
