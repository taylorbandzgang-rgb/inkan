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
