"""Planner / approver / driver / audit log.

Trust split (prototype, one process, separate objects+keys):
- Planner: verifies request, runs declared reads, builds a frozen Plan.
- Approver: holds approver key, signs a grant over hash(plan,...) only.
- Driver: re-derives plan from args, verifies grant/policy/log head,
  performs exactly one write. Cannot write without a grant (I3).
"""
import hashlib
import os
import time
import uuid

from . import crypto as ed25519  # audited lib if available
from .drivers import (GitHubDriver, EmailDriver, LocalRecordDriver,
                      SocialDriver, WalletDriver, validate_wallet_args,
                      DriverDenied, driver_readiness)
from .check import check, eval_pred, OPS
from .ir import canon, sha256_hex
from .parse import duration_seconds


class Denied(Exception):
    pass


class AuditLog:
    def __init__(self, signer_seed, signer_pk, entries=None,
                 on_append=None):
        self.entries = list(entries or [])
        self.seed, self.pk = signer_seed, signer_pk
        self.on_append = on_append

    def append(self, typ, request_id, h, body):
        prev = self.entries[-1]["hash"] if self.entries else "0" * 64
        entry = {"seq": len(self.entries), "time": int(time.time()),
                 "type": typ, "request_id": request_id, "h": h,
                 "body": body, "prev": prev}
        entry["hash"] = sha256_hex(canon(entry))
        if self.on_append is not None:
            self.on_append(entry)  # fsynced journal before visible
        self.entries.append(entry)
        return entry

    def head(self):
        """Signed head: (seq, hash, time, signature). Driver needs fresh."""
        if self.entries:
            seq, h = self.entries[-1]["seq"], self.entries[-1]["hash"]
        else:
            seq, h = -1, "0" * 64
        msg = canon({"seq": seq, "hash": h, "time": int(time.time())})
        return msg, ed25519.sign(self.seed, msg)

    def verify_chain(self):
        prev = "0" * 64
        for e in self.entries:
            if e["prev"] != prev:
                return False
            body = {k: v for k, v in e.items() if k != "hash"}
            if sha256_hex(canon(body)) != e["hash"]:
                return False
            prev = e["hash"]
        return True


class Inkan:
    def __init__(self, program, *, approver_seed=None, approver_pk,
                 log_seed, log_pk, mail_sink=None, protected_paths=(),
                 sink_root=None, state_store=None, wallet_driver=None,
                 aggregate_cap=None, aggregate_window_s=86400):
        check(program, protected_paths=protected_paths)
        self.p = program
        self.policy_hash = sha256_hex(canon(self._policy_ir()))
        self.approver_seed, self.approver_pk = approver_seed, approver_pk
        self.state_store = state_store
        self.aggregate_cap = aggregate_cap
        self.aggregate_window_s = aggregate_window_s
        snap = state_store.snapshot(self.policy_hash) \
            if state_store is not None else None
        self.log = AuditLog(
            log_seed, log_pk,
            entries=snap["log_entries"] if snap else None,
            on_append=(lambda e: state_store.append("log", e))
            if state_store is not None else None)
        if snap and not self.log.verify_chain():
            from .state import StateError
            raise StateError("persisted audit log chain invalid; "
                             "refusing to open (fail closed)")
        self.log_pk = log_pk
        self.mail_sink = mail_sink if mail_sink is not None else []
        self.github_driver = GitHubDriver(sink_root)
        self.email_driver = EmailDriver(sink_root)
        self.social_driver = SocialDriver(sink_root)
        self.wallet_driver = wallet_driver or WalletDriver(sink_root)
        self.local_driver = LocalRecordDriver(sink_root)
        # Safety state survives restart when a journal is attached.
        self.used_grants = snap["used_grants"] if snap else set()
        self.revoked = snap["revoked"] if snap else set()
        self.rate = {}
        self.exposure = list(snap["exposure"]) if snap else []
        if snap:
            for key, ts in snap["rate"]:
                self.rate.setdefault(tuple(key), []).append(ts)
        self.pending = {}  # never persisted: restart voids pending

    def _policy_ir(self):
        p = self.p
        return {"version": p.version, "principals": p.principals,
                "approvers": p.approvers, "resources":
                {k: {"kind": v["kind"], "path": v["path"]}
                 for k, v in p.resources.items()},
                "actions": {k: {"params": v["params"],
                                "effects": v["effects"],
                                "lets": v["lets"], "plans": v["plans"]}
                            for k, v in p.actions.items()},
                "allows": p.allows}

    # -- planner -------------------------------------------------------
    def _resolve(self, val, args, data):
        if val[0] == "lit":
            return val[1]
        if val[0] == "var":
            return data[val[1]] if val[1] in data else args[val[1]]
        if val[0] == "field":  # Reports.file -> the path arg itself
            return args.get(val[1], val[1])
        raise Denied(f"bad value {val}")

    def _validate_args(self, action, args):
        a = self.p.actions[action]
        for q in a["params"]:
            if q["name"] not in args:
                raise Denied(f"missing argument {q['name']}")
            if q["type"] in self.p.types and \
                    args[q["name"]] not in self.p.types[q["type"]]:
                raise Denied(f"{q['name']}={args[q['name']]!r} not in "
                             f"type {q['type']}")
            if q["type"] == "Text" and q["arg"] and \
                    len(str(args[q["name"]])) > int(q["arg"]):
                raise Denied(f"{q['name']} exceeds Text<{q['arg']}>")

    def _build_plan(self, action, args):
        a = self.p.actions[action]
        self._validate_args(action, args)
        data = {}
        for lt in a["lets"]:
            res = self.p.resources[lt["resource"]]
            rel = self._resolve(lt["args"][0][1], args, data) \
                if lt["args"] else args.get("file", "")
            # read arg may be Reports.file -> use 'file' argument
            if lt["args"] and lt["args"][0][1][0] == "field":
                rel = args[lt["args"][0][1][2]] if \
                    lt["args"][0][1][2] in args else args.get("file", "")
            data[lt["var"]] = self._dir_read(res["path"], rel)
        plan = a["plans"][0]
        pargs = {}
        for idx, (key, val) in enumerate(plan["args"]):
            pargs[key or f"arg{idx}"] = self._resolve(val, args, data)
        # Wallet plans fail closed at prepare AND at commit rebuild:
        # malformed address/token/amount never reaches approval.
        if self.p.resources[plan["resource"]]["kind"] == "Wallet":
            err = validate_wallet_args(plan["op"], pargs)
            if err:
                raise Denied(err)
        return {"resource": plan["resource"], "op": plan["op"],
                "args": pargs}

    def _safe_join(self, root, rel):
        root_r = os.path.realpath(root)
        target = os.path.realpath(os.path.join(root_r, str(rel)))
        if target != root_r and not target.startswith(root_r + os.sep):
            raise Denied(f"path escapes resource: {rel!r} (I8)")
        return target

    def _dir_read(self, root, rel):
        path = self._safe_join(root, rel)
        with open(path, "r", encoding="utf-8") as f:
            return f.read()

    def prepare(self, principal, action, args):
        """RECEIVED -> TYPED -> PREPARED or DENIED. Returns request_id."""
        if principal not in self.p.principals:
            raise Denied(f"unknown principal {principal}")
        if action not in self.p.actions:
            raise Denied(f"unknown action {action}")
        if principal in self.revoked or action in self.revoked:
            raise Denied("revoked")
        # Precise denial first: enum/Text type errors name the field
        # and allowed type instead of a generic no-allow-rule.
        self._validate_args(action, args)
        rule = None
        for r in self.p.allows:
            if r["principal"] == principal and r["action"] == action \
                    and eval_pred(r["when"], args):
                rule = r
                break
        if rule is None:
            raise Denied("no allow rule matches (default deny)")
        if rule["limit"]:
            now = time.time()
            window = duration_seconds(rule["limit"]["per"])
            hits = [t for t in self.rate.get((principal, action), [])
                    if now - t < window]
            if len(hits) >= rule["limit"]["count"]:
                raise Denied("rate limit")
            self.rate[(principal, action)] = hits
        plan = self._build_plan(action, args)
        request_id = uuid.uuid4().hex
        h = self._hash(request_id, principal, action, args, plan)
        prep = {"version": self.p.version,
                "request_id": request_id, "principal": principal,
                "action": action, "args": dict(args), "plan": plan,
                "rule": rule, "h": h, "policy_hash": self.policy_hash}
        self.pending[request_id] = prep
        self.log.append("request", request_id, h,
                        {"principal": principal, "action": action})
        self.log.append("plan", request_id, h,
                        {"plan_hash": sha256_hex(canon(plan))})
        return request_id

    def _hash(self, request_id, principal, action, args, plan):
        return sha256_hex(canon({
            "version": self.p.version, "policy_hash": self.policy_hash,
            "request_id": request_id, "principal": principal,
            "action": action, "args": args, "plan": plan}))

    # -- approver ------------------------------------------------------
    def render_for_approval(self, request_id):
        """What the human sees: rendered from the frozen plan, escaped."""
        prep = self.pending[request_id]
        lines = [f"principal: {prep['principal']}",
                 f"action: {prep['action']}",
                 f"write: {prep['plan']['resource']}.{prep['plan']['op']}"]
        for k, v in sorted(prep["plan"]["args"].items()):
            text = str(v)
            shown = text if len(text) <= 200 else \
                text[:200] + f"... [sha256 {sha256_hex(text.encode())}]"
            lines.append(f"  {k}: {shown!r}")
        kind = self.p.resources[prep["plan"]["resource"]]["kind"]
        if not OPS[kind][prep["plan"]["op"]][1]:
            lines.append("IRREVERSIBLE")
        return "\n".join(lines)

    def approval_request_bytes(self, request_id):
        """Canonical bytes for a trusted approver device: exact
        fields only, no agent display text. The device re-derives
        h, renders from these bytes, and signs the grant."""
        prep = self.pending[request_id]
        rule = prep["rule"]
        expires = duration_seconds(rule["mode"]["expires"]) \
            if rule["mode"]["kind"] == "ask" else 300
        return canon({
            "version": prep["version"],
            "policy_hash": prep["policy_hash"],
            "request_id": request_id, "principal": prep["principal"],
            "action": prep["action"], "args": prep["args"],
            "plan": prep["plan"], "h": prep["h"],
            "expires_in_s": expires})

    def approve(self, request_id):
        """Human grant: signature over {h, not_after}. Approver key only."""
        prep = self.pending[request_id]
        rule = prep["rule"]
        if self.approver_seed is None:
            raise Denied("this process holds no approver key")
        if rule["mode"]["kind"] != "ask":
            raise Denied("auto rule needs no human grant")
        not_after = int(time.time()) + duration_seconds(rule["mode"]["expires"])
        msg = canon({"h": prep["h"], "not_after": not_after})
        grant = {"h": prep["h"], "not_after": not_after,
                 "sig": ed25519.sign(self.approver_seed, msg).hex(),
                 "kind": "human"}
        self.log.append("grant", request_id, prep["h"], {"kind": "human"})
        return grant

    def auto_grant(self, request_id):
        prep = self.pending[request_id]
        if prep["rule"]["mode"]["kind"] != "auto":
            raise Denied("ask rule needs a human grant (I6)")
        not_after = int(time.time()) + 300
        grant = {"h": prep["h"], "not_after": not_after,
                 "sig": None, "kind": "auto"}
        self.log.append("grant", request_id, prep["h"], {"kind": "auto"})
        return grant

    def revoke(self, target):
        if self.state_store is not None:
            self.state_store.append("revoke", target)
        self.revoked.add(target)
        self.log.append("revoke", "-", target, {"target": target})

    # -- driver --------------------------------------------------------
    def commit(self, request_id, grant):
        """GRANTED -> INTENT_LOGGED -> DONE/FAILED. Exact or nothing."""
        prep = self.pending.get(request_id)
        if prep is None:
            raise Denied("unknown request")
        # I5 policy binding
        if prep["policy_hash"] != self.policy_hash:
            raise Denied("policy changed; grant void (I5)")
        # I1 exactness: rebuild plan from args, rehash, compare
        rebuilt = self._build_plan(prep["action"], prep["args"])
        h = self._hash(request_id, prep["principal"], prep["action"],
                       prep["args"], rebuilt)
        if h != prep["h"] or grant.get("h") != h:
            raise Denied("grant does not match exact action (I1)")
        # I2 single use, I4 freshness + revocation
        if h in self.used_grants:
            raise Denied("grant replay (I2)")
        if h in self.revoked or prep["principal"] in self.revoked \
                or prep["action"] in self.revoked:
            raise Denied("revoked (I4)")
        if time.time() > grant["not_after"]:
            raise Denied("grant expired (I4)")
        # I6 human grant for irreversible / ask rules
        kind = self.p.resources[rebuilt["resource"]]["kind"]
        irreversible = not OPS[kind][rebuilt["op"]][1]
        if irreversible or prep["rule"]["mode"]["kind"] == "ask":
            if grant.get("kind") != "human" or not grant.get("sig"):
                raise Denied("irreversible write needs human grant (I6)")
            msg = canon({"h": h, "not_after": grant["not_after"]})
            if not ed25519.verify(self.approver_pk, msg,
                                  bytes.fromhex(grant["sig"])):
                raise Denied("bad approver signature (I6)")
        # fresh signed log head required (revocation freshness)
        head_msg, head_sig = self.log.head()
        if not ed25519.verify(self.log_pk, head_msg, head_sig):
            raise Denied("bad log head")
        import json as _json
        if time.time() - _json.loads(head_msg)["time"] > 30:
            raise Denied("stale log head")
        # Aggregate exposure cap across send+approve (wallet):
        # per-action caps alone allow cap x rate out the door.
        exposure_amount = None
        if self.aggregate_cap is not None and kind == "Wallet" \
                and rebuilt["op"] in ("send", "approve"):
            from decimal import Decimal
            now = time.time()
            spent = sum(Decimal(a) for ts, a in self.exposure
                        if now - ts < self.aggregate_window_s)
            exposure_amount = Decimal(str(rebuilt["args"]["amount"]))
            if spent + exposure_amount > Decimal(
                    str(self.aggregate_cap)):
                raise Denied(
                    f"aggregate cap: {spent} + {exposure_amount} "
                    f"exceeds {self.aggregate_cap} in window")
        # I3 order: intent logged before write
        self.log.append("intent", request_id, h, {})
        if self.state_store is not None:
            # Used-grant + exposure journaled (fsynced) BEFORE the
            # write: a crash here burns the grant and counts the
            # exposure -- conservative, never replayable.
            self.state_store.append("used_grant", h)
            if exposure_amount is not None:
                self.state_store.append(
                    "exposure", {"time": int(time.time()),
                                 "amount": str(exposure_amount)})
        self.used_grants.add(h)
        if exposure_amount is not None:
            self.exposure.append((time.time(), str(exposure_amount)))
        try:
            result = self._execute(
                rebuilt, context={"prep": prep, "grant": grant})
        except Exception as e:
            self.log.append("outcome", request_id, h,
                            {"status": "FAILED", "error": str(e)})
            raise
        self.log.append("outcome", request_id, h, {"status": "DONE"})
        key = (prep["principal"], prep["action"])
        ts = time.time()
        if self.state_store is not None:
            self.state_store.append(
                "rate_hit", {"key": list(key), "time": int(ts)})
        self.rate.setdefault(key, []).append(ts)
        del self.pending[request_id]
        return result

    def _execute(self, plan, context=None):
        res = self.p.resources[plan["resource"]]
        if res["kind"] == "Smtp" and plan["op"] == "send":
            msg = {"to": plan["args"].get("to"),
                   "subject": plan["args"].get("subject"),
                   "body": plan["args"].get("body")}
            self.mail_sink.append(msg)
            return msg
        if res["kind"] == "GitHub":
            return self.github_driver.execute(res, plan["op"], plan["args"])
        if res["kind"] == "Email":
            msg = self.email_driver.execute(res, plan["op"], plan["args"])
            self.mail_sink.append(msg)
            return msg
        if res["kind"] == "Social":
            return self.social_driver.execute(res, plan["op"], plan["args"])
        if res["kind"] == "Wallet":
            return self.wallet_driver.execute(
                res, plan["op"], plan["args"], context=context)
        if res["kind"] == "Local":
            return self.local_driver.execute(res, plan["op"], plan["args"])
        if res["kind"] == "Dir" and plan["op"] == "create":
            rel = plan["args"].get("name") or plan["args"].get("arg0")
            text = plan["args"].get("text") or plan["args"].get("arg1", "")
            path = self._safe_join(res["path"], rel)
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            # create without overwrite; refuse symlink target
            if os.path.islink(path):
                raise Denied("symlink target refused (I8)")
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(str(text))
            return {"created": path}
        raise Denied(f"driver has no {res['kind']}.{plan['op']}")


    def driver_readiness(self):
        """Per-resource driver readiness (doctor). Dir/Smtp are inline."""
        by_kind = {"GitHub": self.github_driver, "Email": self.email_driver,
                   "Social": self.social_driver, "Wallet": self.wallet_driver,
                   "Local": self.local_driver}
        out = {}
        for name, res in sorted(self.p.resources.items()):
            drv = by_kind.get(res["kind"])
            if drv is None:
                _exists = os.path.exists(res["path"])
                _writable = bool(_exists and os.access(res["path"], os.W_OK))
                out[name] = {"driver": "inline", "resource_kind": res["kind"],
                             "ops": ["create"] if res["kind"] == "Dir" else ["send"],
                             "live": False, "mode": "local sink / confined dir",
                             "path": res["path"], "path_exists": _exists,
                             "sink_root": res["path"],
                             "sink_exists": _exists,
                             "sink_writable": _writable,
                             "writable": _writable,
                             "ready": _writable if res["kind"] == "Dir" else True,
                             "verdict": ("demo-ready, not production "
                                         "(confined dir / mail sink)"),
                             "not_wired": res["kind"] == "Smtp",
                             "live_swap_step": ("Dir is already real (confined, create-only)"
                                                if res["kind"] == "Dir" else
                                                "Smtp send is a sink until an SMTP driver lands")}
            else:
                out[name] = driver_readiness(drv, res)
        return out
