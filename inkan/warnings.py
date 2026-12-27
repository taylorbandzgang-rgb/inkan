"""Policy placeholder / not-wired warnings (usability P0).

`check` proves a policy is well-formed; it does not prove the policy
is production-ready. Autogen output and the examples deliberately
contain placeholder keys, example domains, /tmp sinks and local-record
drivers. Those must be loud in every operator-facing command
(check / autogen / doctor / mcp startup), never a bare "ok".
"""
import re

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_PLACEHOLDER = re.compile(
    r"AGENT|PHONE|LAPTOP|MUSE|DOMENIC|TODO|EXAMPLE|PLACEHOLDER",
    re.IGNORECASE)


def _key_warning(owner, name, value):
    raw = str(value)
    body = raw.split(":", 1)[1] if ":" in raw else raw
    if _HEX64.match(body) and not _PLACEHOLDER.search(body):
        return None
    label = f"{owner} {name}" if name else owner
    return (f"{label}: placeholder key {raw!r} -- replace with "
            f"a real Ed25519 public key (see `inkan keygen`)")


def policy_warnings(prog):
    """-> list[str] human warnings; empty means no placeholder found.
    Warnings never fail check; they stop "ok" being misread as prod."""
    out = []
    for name, value in sorted(prog.principals.items()):
        w = _key_warning("principal", name, value)
        if w:
            out.append(w)
    for name, value in sorted(prog.approvers.items()):
        w = _key_warning("approver", name, value)
        if w:
            out.append(w)
    for value in prog.signers.get("keys", []):
        w = _key_warning("signer", "", value)
        if w:
            out.append(w)
    for name, res in sorted(prog.resources.items()):
        path = str(res.get("path", ""))
        kind = res.get("kind", "")
        if "example.com" in path or "example.org" in path:
            out.append(f"resource {name}: example endpoint {path!r} -- "
                       f"replace with the real endpoint")
        if path == "/tmp" or path.startswith("/tmp/"):
            out.append(f"resource {name}: /tmp path {path!r} -- demo "
                       f"sink, not a production location")
        if path == "owner/repo":
            out.append(f"resource {name}: placeholder repo "
                       f"'owner/repo' -- pass --repo owner/name")
        if path.startswith("/TODO/") or "TODO" in path:
            out.append(f"resource {name}: TODO path {path!r} -- "
                       f"replace with the real resource")
        if kind == "Wallet":
            out.append(f"resource {name}: NOT WIRED -- Wallet driver "
                       f"is a local sink (live=False, no seed/key/"
                       f"funds/network); it records the approved "
                       f"plan and moves no crypto")
        if kind == "Local":
            out.append(f"resource {name}: NOT WIRED -- Local.record "
                       f"only records the approved plan to a local "
                       f"sink; it performs no upstream write "
                       f"(deletes/sends nothing)")
    for tname, values in sorted(prog.types.items()):
        bad = [v for v in values
               if "example.com" in str(v) or "example.org" in str(v)]
        if bad:
            out.append(f"type {tname}: example values {bad} -- replace "
                       f"with real selectors before production")
    # Actions whose plan lands on a Local sink, named individually so
    # e.g. files_delete can never be mistaken for a gated delete.
    for aname, action in sorted(prog.actions.items()):
        for plan in action.get("plans", []):
            res = prog.resources.get(plan.get("resource"), {})
            if res.get("kind") == "Local":
                out.append(f"action {aname}: NOT WIRED -- records only "
                           f"via {plan['resource']}.{plan['op']}; the "
                           f"upstream tool is never called")
    return out
