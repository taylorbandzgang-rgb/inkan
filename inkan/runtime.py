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
    def __init__(self, signer_seed, signer_pk):
        self.entries = []
        self.seed, self.pk = signer_seed, signer_pk

    def append(self, typ, request_id, h, body):
        prev = self.entries[-1]["hash"] if self.entries else "0" * 64
        entry = {"seq": len(self.entries), "time": int(time.time()),
                 "type": typ, "request_id": request_id, "h": h,
                 "body": body, "prev": prev}
        entry["hash"] = sha256_hex(canon(entry))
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
                 sink_root=None):
        check(program, protected_paths=protected_paths)
        self.p = program
        self.policy_hash = sha256_hex(canon(self._policy_ir()))
        self.approver_seed, self.approver_pk = approver_seed, approver_pk
        self.log = AuditLog(log_seed, log_pk)
        self.log_pk = log_pk
        self.mail_sink = mail_sink if mail_sink is not None else []
        self.github_driver = GitHubDriver(sink_root)
        self.email_driver = EmailDriver(sink_root)
        self.social_driver = SocialDriver(sink_root)
        self.wallet_driver = WalletDriver(sink_root)
        self.local_driver = LocalRecordDriver(sink_root)
        self.used_grants = set()       # I2 single use
        self.revoked = set()           # grant hashes / principal / action
        self.rate = {}                 # (principal,action) -> [timestamps]
        self.pending = {}              # request_id -> prepared dict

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
        prep = {"request_id": request_id, "principal": principal,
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
        # I3 order: intent logged before write
        self.log.append("intent", request_id, h, {})
        self.used_grants.add(h)
        try:
            result = self._execute(rebuilt)
        except Exception as e:
            self.log.append("outcome", request_id, h,
                            {"status": "FAILED", "error": str(e)})
            raise
        self.log.append("outcome", request_id, h, {"status": "DONE"})
        key = (prep["principal"], prep["action"])
        self.rate.setdefault(key, []).append(time.time())
        del self.pending[request_id]
        return result

    def _execute(self, plan):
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
            return self.wallet_driver.execute(res, plan["op"], plan["args"])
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
