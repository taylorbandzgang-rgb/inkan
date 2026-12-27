"""Static checker: types (Selector vs Data), effects, T-ALLOW, self-guard."""
import fnmatch
import os

# driver operation table: kind -> op -> (reversible, selector_arg_indexes/names)
OPS = {
    "Dir": {
        "read_file": ("read", True),
        "file": ("read", True),
        "create": ("write", True),    # never overwrites -> reversible
        "write": ("write", False),
        "delete": ("write", False),
    },
    "Smtp": {
        "send": ("write", False),     # email is irreversible
    },
    "Email": {
        "send": ("write", False),
        "draft": ("write", True),     # unsent draft is reversible
    },
    "GitHub": {
        "create_issue": ("write", False),  # public, notifications sent
        "comment": ("write", False),
        "publish": ("write", False),       # public release/push
        "create_draft": ("write", True),
    },
    "Social": {
        "post": ("write", False),          # public, irreversible
        "draft": ("write", True),
    },
    "Wallet": {
        "quote": ("write", True),     # moves nothing, reversible
        "send": ("write", False),     # crypto transfer is irreversible
        "approve": ("write", False),  # spender allowance is irreversible
    },
    "Local": {
        # create-only local record sink (autogen unknown tools);
        # reversibility is per-action policy, checker treats record
        # as reversible-capable and autogen only autos reversible
        # classifications -- unknown writes get ask rules.
        "record": ("write", True),
    },
}
# argument names that choose a target (Selector position)
SELECTOR_ARGS = {"to", "name", "path", "file", "account", "recipient",
                 "channel", "repo", "spender", "token", "chain",
                 "contract"}
PROTECTED_HINTS = ("inkan", "policy", "keys", "audit.log", ".inkan")


class CheckError(Exception):
    pass


def check(p, protected_paths=()):
    errors = []

    def err(msg): errors.append(msg)

    # resources: self-guard I8 (static half)
    for name, r in p.resources.items():
        path = r["path"]
        if r["kind"] == "Dir":
            norm = os.path.normpath(path)
            if norm == os.sep:
                err(f"resource {name}: path / is forbidden (I8)")
            for prot in protected_paths:
                prot = os.path.normpath(prot)
                if norm == prot or norm.startswith(prot + os.sep) or \
                        prot.startswith(norm + os.sep):
                    err(f"resource {name}: overlaps protected {prot} (I8)")
            base = os.path.basename(norm)
            if base in PROTECTED_HINTS:
                err(f"resource {name}: names Inkan's own {base} (I8)")

    for aname, a in p.actions.items():
        uses = set(a["effects"])
        param_names = {q["name"] for q in a["params"]}
        data_vars = set()
        for lt in a["lets"]:
            res = lt["resource"]
            if res not in p.resources:
                err(f"{aname}: read from unknown resource {res}")
                continue
            if ("read", res) not in uses:
                err(f"{aname}: read {res} not in uses (confinement I7)")
            kind = p.resources[res]["kind"]
            op = OPS.get(kind, {}).get(lt["op"])
            if not op or op[0] != "read":
                err(f"{aname}: {res}.{lt['op']} is not a read operation")
            data_vars.add(lt["var"])
        if len(a["plans"]) != 1:
            err(f"{aname}: exactly one plan required, got {len(a['plans'])}")
            continue
        plan = a["plans"][0]
        res = plan["resource"]
        if res not in p.resources:
            err(f"{aname}: plan on unknown resource {res}")
            continue
        if ("write", res) not in uses:
            err(f"{aname}: write {res} not in uses (confinement I7)")
        kind = p.resources[res]["kind"]
        op = OPS.get(kind, {}).get(plan["op"])
        if not op or op[0] != "write":
            err(f"{aname}: {res}.{plan['op']} is not a write operation")
        # Selector vs Data: target positions may not be fed by read data
        for idx, (key, val) in enumerate(plan["args"]):
            is_selector = (key in SELECTOR_ARGS) or (key is None and idx == 0)
            if is_selector and val[0] == "var" and val[1] in data_vars:
                err(f"{aname}: Data used as Selector in plan "
                    f"{res}.{plan['op']} arg {key or idx} (T-PLAN)")
            if val[0] == "var" and val[1] not in param_names | data_vars:
                err(f"{aname}: unbound variable {val[1]}")
            if val[0] == "field" and val[1] not in param_names:
                err(f"{aname}: unbound variable {val[1]}")

    for rule in p.allows:
        if rule["principal"] == "*" or rule["action"] == "*":
            err("wildcard allow is forbidden")
            continue
        if rule["principal"] not in p.principals:
            err(f"allow: unknown principal {rule['principal']}")
        if rule["action"] not in p.actions:
            err(f"allow: unknown action {rule['action']}")
            continue
        a = p.actions[rule["action"]]
        if rule["mode"]["kind"] == "ask" and \
                rule["mode"]["approver"] not in p.approvers:
            err(f"allow {rule['action']}: unknown approver "
                f"{rule['mode']['approver']}")
        if rule["mode"]["kind"] == "auto":
            # T-ALLOW: auto implies reversible and no read
            plan = a["plans"][0] if a["plans"] else None
            if plan:
                kind = p.resources[plan["resource"]]["kind"]
                reversible = OPS[kind][plan["op"]][1]
                if not reversible:
                    err(f"allow {rule['action']}: auto on irreversible "
                        f"{plan['resource']}.{plan['op']} (T-ALLOW/I6)")
            if a["lets"]:
                err(f"allow {rule['action']}: auto action may not read (T-ALLOW)")

    if errors:
        raise CheckError("; ".join(errors))
    return True


def eval_pred(pred, args) -> bool:
    if pred is None:
        return True
    if pred[0] == "and":
        return eval_pred(pred[1], args) and eval_pred(pred[2], args)
    if pred[0] == "or":
        return eval_pred(pred[1], args) or eval_pred(pred[2], args)
    _, name, op, lit = pred
    val = args.get(name)
    if val is None:
        return False
    if op == "==":
        return str(val) == lit
    if op == "matches":
        return fnmatch.fnmatch(str(val), lit)
    if op == "<=":
        # Decimal, never float: float("1.0000000000000001") == 1.0
        # would smuggle an over-cap amount past a wallet cap.
        from decimal import Decimal, InvalidOperation
        try:
            return Decimal(str(val)) <= Decimal(lit)
        except InvalidOperation:
            return False
    return False
