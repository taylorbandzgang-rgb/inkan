# Case study: Inkan gates its own operator (Bob-style dogfood)

Bob Coggeshall built sudo (~1980, with Cliff Spencer) for his own
daily pain: shared root password, staying in a root shell, no log of
who did what. The fix was a named user, one command, policy, and a
log. Todd Miller later reworked and has maintained it since 1994.

Muse's daily pain as Domenic's operator is the same shape. Muse
sends email, posts, and publishes on Domenic's behalf under an
exact-copy approval rule — "show the draft, send exactly that" —
that lives in chat, enforced by discipline. Discipline is what sudo
replaced. So the first real Inkan policy gates the operator itself:
[`examples/operator.inkan`](examples/operator.inkan).

## The policy

| Action | Reversible? | Rule |
|---|---|---|
| `draft_email` | yes | `auto`, 50/hour — no human needed |
| `send_email` | no | `ask domenic`, grant expires 5m, 5/day |
| `post_update` | no | `ask domenic`, grant expires 5m, 5/day |
| `publish_release` | no | `ask domenic`, grant expires 5m, 3/day |

Principal is `muse`; approver is `domenic`. Recipients and channels
are closed enum types, so a poisoned document cannot name a new
target. Approval signs a hash of the whole action — recipient,
subject, and body — never the tool name.

## Run it

```sh
python3 -m inkan.cli check examples/operator.inkan
python3 -m inkan.cli operator-demo --proof proof.json
python3 -m unittest discover -s tests   # includes tests/test_operator.py
```

Actual output (2026-12-26):

```text
examples/operator.inkan: ok (4 actions, 4 allow rules)
1. Draft email (reversible, auto -- no human):
   drafted to local sink, live=False
2. Poisoned recipient outside the enum:
   denied: to='attacker@evil.example' not in type Recipient
3. Send email, Domenic approves the exact action:
   [domenic sees]
   principal: muse
   action: send_email
   write: Mail.send
     body: 'Exact text approved, nothing else.'
     subject: 'Inkan operator demo'
     to: 'ops@example.com'
   IRREVERSIBLE
   sent to local sink, live=False
4. Replay the same grant:
   denied: grant replay (I2)
5. Post, then tamper with the text after approval:
   [domenic sees]
   principal: muse
   action: post_update
   write: Social.post
     channel: 'x'
     text: 'Inkan gates my operator actions.'
   IRREVERSIBLE
   denied: grant does not match exact action (I1)
   posted exact text to local sink, live=False
6. Publish without a human grant:
   denied: ask rule needs a human grant (I6)
   denied: irreversible write needs human grant (I6)
7. Publish, Domenic approves the exact action:
   [domenic sees]
   principal: muse
   action: publish_release
   write: Repo.publish
     body: 'Release notes, exact copy.'
     title: 'Inkan operator demo'
   IRREVERSIBLE
   published to local sink, live=False
log entries: 20; chain valid: True; human grants: 3; denied: 5; live sends/posts/publishes: 0
```

## Log proof

`--proof proof.json` writes the machine-checkable record: policy
hash, every approval screen as rendered, the five denials with
reasons, counts (3 human grants, 1 auto grant, 4 outcomes DONE),
and the full hash-chained log (seq, type, request id, action hash,
entry hash, prev link) with `chain_valid: true`. For each completed
request the log order is grant → intent → outcome: no write without
a grant, intent recorded before the write. `tests/test_operator.py`
asserts all of this, including that every sink result is
`live: false`.

## Honest limits

- **Nothing was actually sent, posted, or published.** Drivers are
  local sinks; `live=False` on every result. This proves the
  policy/grant/log path, not a live integration.
- **The approver is scripted in the demo.** It renders exactly what
  Domenic would see, then signs with a demo-only key in the same
  process. Production needs the approver key on Domenic's device
  and the driver in a separate process/user (see `MIGRATION.md`) —
  until then this is a proof of the model on our own workflow, not
  enforcement over Muse's real tools.
- Recipient/channel enums use `example.com` placeholders; a real
  policy names real targets and is signed by two keys.
- A human can still approve a correctly displayed harmful action.
  Inkan makes approval exact and logged; it does not make it wise.

Next step, in Bob order: use it daily on one real action (email
drafts auto, sends ask) with the approver on Domenic's phone, log
the proof, then share.
