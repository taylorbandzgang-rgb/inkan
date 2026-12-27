# Inkan conformance

Self-attested, runnable criteria — not an external certification.
A host may claim "Inkan conformant" only if `inkan conformance`
passes every criterion on its own setup:

| Criterion | Invariant |
|---|---|
| Exact-action grant (tamper after approval denied) | I1 |
| Single-use grant (replay denied, incl. in driver process) | I2 |
| Unforgeable approval (forged signature denied) | I6 |
| Self-guard (policy self-edit denied) | I8 |
| Approval only when irreversible (`auto` rejected for irreversible) | T-ALLOW/I6 |
| Auto policy from MCP schema checks; send=ask, draft/note=auto, reads skipped | adoption |
| Separate-process driver (different pid, no approver seed, log chain valid) | P1 |
| Crypto backend named (audited lib = PASS; pure-Python prototype = WARN, summary shows warning count) | honesty |
| Audit log hash chain valid | I3 |

Badge for your README once passing (link it to your conformance run):

```md
[![Inkan conformance](https://img.shields.io/badge/Inkan-conformant-brightgreen)](CONFORMANCE.md)
```

Do not display the badge for a fork that weakens a criterion; add
criteria, never remove them silently.
