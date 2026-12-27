"""Clear denial reasons + one-step fix suggestions.

Complaint fix: "false denials / breaks workflow" -- a bare ``denied``
gives the operator (and the model) nothing to act on. Every denial is
classified into a stable code with a plain reason and the single next
step that could legitimately fix it. Suggestions never widen policy
automatically: policy changes stay a human, signed decision.
"""
import re

# (pattern, code, fix, retryable_with_same_args)
_RULES = [
    (r"not in type (\w+)", "selector_not_allowed",
     "Use one of the declared values for that field, or ask the "
     "operator to add the value to the type in policy (signed change).",
     False),
    (r"no allow rule matches", "no_allow_rule",
     "No rule permits this principal+action with these arguments. "
     "Check the arguments against the allow rule's `when` clause, or "
     "ask the operator to add a narrow allow rule.",
     False),
    (r"rate limit", "rate_limited",
     "Wait for the limit window to pass; do not retry in a loop. "
     "Operator can raise the rule limit in policy if this is expected.",
     False),
    (r"path escapes resource|symlink target", "path_escape",
     "Use a relative path inside the declared resource; `../` and "
     "symlink escapes are refused by design (I8).",
     False),
    (r"missing argument (\w+)", "missing_argument",
     "Supply the missing argument exactly as declared in the action.",
     False),
    (r"exceeds Text<(\d+)>", "text_too_long",
     "Shorten the text to the declared maximum, or split the write.",
     False),
    (r"unknown principal", "unknown_principal",
     "Principal is fixed server-side by the operator; check the "
     "--principal value against policy declarations.",
     False),
    (r"unknown action|unknown tool", "unknown_action",
     "Call tools/list and use a declared action name; there is no "
     "shell/approve/policy tool by design.",
     False),
    (r"unexpected arguments", "unexpected_arguments",
     "Remove arguments not declared in the action schema.",
     False),
    (r"arguments must be strings", "argument_type",
     "Pass every argument as a string, per the tool schema.",
     False),
    (r"human rejected", "human_rejected",
     "A person rejected this exact action. Do not retry it unchanged; "
     "ask what should change.",
     False),
    (r"needs a human grant|needs human grant", "human_grant_required",
     "Irreversible/ask writes need a person to approve the exact "
     "action out of band (phone/tty queue); the agent cannot self-approve.",
     False),
    (r"grant does not match exact action", "exactness_mismatch",
     "Arguments or content changed after approval (I1). Re-request "
     "approval for the new exact action; never reuse the old grant.",
     False),
    (r"grant replay", "grant_replay",
     "Grants are single-use (I2). Submit a fresh request if the write "
     "is still wanted.",
     False),
    (r"grant expired", "grant_expired",
     "Approval expired before commit (I4). Re-request approval.",
     False),
    (r"revoked", "revoked",
     "This grant/principal/action was revoked. Operator must lift the "
     "revocation in policy/log before any retry.",
     False),
    (r"policy changed", "policy_changed",
     "Policy changed, voiding pending grants (I5). Re-request under "
     "the new policy.",
     False),
    (r"bad approver signature|bad log head|stale log head",
     "signature_or_log",
     "Signature/log-head verification failed. Check approver/log keys "
     "and that the log process is running; do not bypass.",
     False),
    (r"no such pending approval", "no_pending",
     "That request is not waiting (already decided, expired, or wrong "
     "id). List pending approvals and pick a current id.",
     False),
    (r"wallet (amount|token|to|spender)=", "wallet_field_invalid",
     "Wallet fields fail closed: allowlisted 0x address, plain token "
     "symbol, positive plain-decimal amount within the policy cap. "
     "No sign/exponent/unlimited amounts; operator widens policy "
     "only by signed change.",
     False),
    (r"driver has no|wallet driver has no", "driver_missing_op",
     "No driver implements this resource operation yet. See "
     "`inkan doctor` for driver readiness and the live-swap step.",
     False),
    (r"auto rule needs no human grant", "auto_no_grant_needed",
     "This rule is auto (reversible); commit with the auto grant, "
     "no human approval needed.",
     False),
    (r"holds no approver key", "no_approver_key",
     "This process cannot approve. Route the request to the approver "
     "device/process that holds the key.",
     False),
]


def explain(message):
    """Classify a denial message -> dict(code, reason, fix, retryable)."""
    text = str(message)
    for pattern, code, fix, retryable in _RULES:
        if re.search(pattern, text):
            return {"code": code, "reason": text, "fix": fix,
                    "retryable_same_args": retryable}
    return {"code": "denied", "reason": text,
            "fix": "Read the reason, correct the request or policy, "
                   "then submit a fresh request. Do not retry unchanged.",
            "retryable_same_args": False}


def format_denial(message):
    """One-line human/model readable denial with fix suggestion."""
    d = explain(message)
    return (f"denied [{d['code']}]: {d['reason']} "
            f"Fix: {d['fix']}")
