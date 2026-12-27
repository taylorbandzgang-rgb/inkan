# inkan-authority — asset / demo / grant money packet

Public product name: **inkan-authority** (internal codename `inkan`).
2026-12-27 · Domenic Lipoma · **DRAFT ONLY — nothing submitted, posted, or sent. Every item below needs Domenic's exact-copy approval before use.**

Repo: https://github.com/taylorbandzgang-rgb/inkan · 67/67 tests re-verified 2026-12-27 (50.3s, pure-Python crypto backend)

## Honest money verdict first
- inkan-authority is an **asset**, not instant bounty: demo → users → grants/hackathon prizes → credibility for paid security work.
- Realistic near money, in order: **FUTO microgrant $1–5k (rolling, best fit)**, **Frontier Security Hackathon Jan 15–17 2027 ($400 track / $1k grand)**, **GitHub Secure OSS Fund $10k (rolling, needs traction)**, **NLnet €5–50k (deadline Jan 3 2027 but EU-dimension gate — likely ineligible as US solo, verify before effort)**.
- Everything pays weeks–months after acceptance, $0 is a real outcome everywhere. Prize pools are not wages.
- **LICENSE fixed 2026-12-27** (Apache-2.0 `LICENSE` file added locally, not yet published). **Renamed 2026-12-27: public product is `inkan-authority`** (internal codename `inkan`); bare "Inkan" was crowded — PyPI `inkan` taken by unrelated ML package, other `inkan mcp`/trust-auth software live (`NAME-CHECK.md`). Repo URL still `taylorbandzgang-rgb/inkan` until a separate repo rename.

---

## 1. Pitch one-pager (exact text, approval needed)

### inkan-authority — sudo for AI agents

**Problem.** Sudo solved all-or-nothing root in 1980: named user, one command, policy, log. AI agent hosts recreated the flaw: one component identifies the caller, decides approval, executes the write, and records it — so a flaw in approval becomes a flaw in everything. Approval is cached by tool *name*, commands change after approval, confirmations are forged as ordinary data, and agents edit their own permission settings. Four real CVE patterns, across multiple products. MCP's spec only *recommends* a human who can deny tool calls; measured studies find most destructive MCP tools have no server-side confirmation at all.

**Product.** inkan-authority is a small open-source language + MCP gateway where a handler can only *describe* one write (a frozen Plan), and a separate driver performs exactly what signed policy or a person approved. Approval signs a hash of the whole action — recipient, subject, body — never a tool name. Default deny. Irreversible writes always need a human signature the agent cannot produce. Data read from a file can fill content but can never choose a target. Every grant is single-use, expiring, revocable, and hash-chain logged.

**Proof today (v0.1 prototype, public).**
- 67/67 tests; attack suite reproduces the four CVE patterns against a deliberately flawed toy host, then shows each failing against inkan-authority (invariants I1–I8).
- MCP adapter: each declared action is one tool; there is no approve tool, so the agent cannot approve itself. `autogen` turns an existing MCP server's tool list into a check-passing policy — operator reviews, doesn't author a language.
- Dogfood: first policy gates its own operator — draft email auto, send/post/publish each need Domenic's exact-action grant. Log proof: 20 entries, chain valid, 0 live sends in demo.
- Conformance kit 9/9, denial reasons with one-step fixes, separate-process driver holding no approver seed.

**Honest limits.** Prototype: drivers are local sinks (live GitHub/email swap is one `execute()` each), approver is CLI/pending queue not a phone app yet, audited crypto is wired but pure-Python fallback is what tests exercised here, separate OS-user deployment documented not automated. Prior art exists (CaMeL, TACIT, Tenuo, Cedar, Biscuit) — claim is the small reviewable combination + runnable attack tests, not novelty of exact-argument approval.

**Ask.** $[AMOUNT] to ship: (1) live GitHub + email drivers, (2) signed phone approver, (3) separate-OS-user deployment + outside security review, (4) conformance kit other MCP hosts can run. Milestones public, code Apache-2.0.

**Why now.** Agent write tools are shipping faster than their approval models. The enforcement layer is missing; big vendors sell identity/observability consoles. inkan-authority is the tiny auditable gateway a solo dev or small team can review in an afternoon.

— Domenic Lipoma · github.com/taylorbandzgang-rgb/inkan

---

## 2. Demo script / video plan (90 seconds, poisoned README)

Format: screen recording, terminal + phone-sized approval card, Domenic voiceover (not AI voice — hackathon rules may require entrant explaining, e.g. Open Agentic Web Challenge states explanation must not be AI-generated). Captions burned in. No live accounts, local sinks only, say so on screen.

| Time | Screen | Say (exact script) |
|---|---|---|
| 0:00–0:10 | Title: "inkan-authority — sudo for AI agents" | "Sudo fixed all-or-nothing root. AI agents brought it back: approve a tool name once, and anything runs." |
| 0:10–0:25 | Toy host: approve `send_email`, agent sends to attacker, succeeds, red | "This is the real pattern — approval by name. Four CVE classes look like this." |
| 0:25–0:40 | Same attack through inkan-authority MCP gateway: denied, denial code + fix shown | "Through inkan-authority, the poisoned README can't name a new recipient. Denied, with the reason." |
| 0:40–0:55 | Legit send: approval card shows exact recipient/subject/body, IRREVERSIBLE, Domenic approves | "A real send asks me — exact action, signed. Not the tool name. The whole thing." |
| 0:55–1:10 | Tamper body after approval → denied I1; replay grant → denied I2 | "Change one byte after approval: refused. Replay the grant: refused." |
| 1:10–1:20 | Log proof: 20 entries, chain valid, grant→intent→outcome | "Everything logged, hash-chained. No grant, no write." |
| 1:20–1:30 | Repo URL + quickstart command | "Open source, 67 tests, two-minute quickstart. inkan-authority — exact-action authority." |

Production checklist:
- [ ] Fresh clone on camera: `git clone … && python3 -m venv .venv && .venv/bin/pip install -e '.[crypto]' && .venv/bin/inkan quickstart` (proves install story, PEP 668-safe)
- [ ] Pre-record toy-host success + inkan-authority denials as backup clips (live demo failure insurance)
- [ ] 3-minute cut for hackathons that allow it: add autogen from a real MCP tools/list + pending approve from second terminal
- [ ] Thumbnail text: "Approve the action. Not the tool name."
- [ ] Description links repo + CASE-STUDY.md; disclose AI-assisted development honestly where asked (NLnet explicitly: proposals by humans, disclose generative AI use)

---

## 3. Grant / prize targets — verified 2026-12-27, recheck before applying

| Target | Money | Deadline | Fit / gate | Source |
|---|---|---|---|---|
| **FUTO Microgrants** | $1,000–$5,000 one-time | Rolling, applications open now, no deadline stated | **Best first apply.** Early-stage OSS challenging tech oligopoly, US funder, email application. inkan-authority angle: user-controlled agent authority vs platform consoles. | https://futo.tech/grants |
| **Frontier Security Hackathon 2027** | $3,000+ pool; $1,000 grand, $400/track, $400 Best Break | **Jan 15 18:00 CET – Jan 17 12:00 CET 2027 submissions close** | **Best demo fit.** Agent supply chain track (MCP servers/tool definitions, signing/provenance). Entries built during event, public repo MIT/Apache-2.0, demo video ≤3 min — plan a during-event build increment (e.g. live driver or phone approver), don't just resubmit existing repo if rules require new work; verify rules on official page. | https://luma.com/jdrcdows |
| **GitHub Secure Open Source Fund** | $10,000/project tranches + training + Azure credits | Rolling, considered for all sessions | Maintainer 18+, Sponsors region, clear OSS license. Gate: projects "many people depend on" / traction + governance — apply after demo/users, or apply now honestly as early and expect waitlist. | https://github.com/open-source/github-secure-open-source-fund |
| **NLnet (Restack / CodeSupply / open call)** | €5,000–€50,000 first grant | **Jan 3 2027, 12:00 CET** (then Mar 3 2027 cycle) | **Eligibility risk:** EU-supported funds require strong European dimension / Horizon Europe-eligible applicants mostly. Domenic US solo likely ineligible for themed funds; open call may differ — verify eligibility + AI-use disclosure rule before spending effort. Proposals must be by humans, disclose generative AI. | https://nlnet.nl/propose/ |
| **Alpha-Omega (OpenSSF)** | Typically $50,000–$100,000 (aggregator-reported; official page: amount co-designed) | Q1 intake **Jan 1–31 2027**, decision/funding March | Critical OSS maintainers, OSI license proof required. inkan-authority not yet critical/widely depended-on — stretch; better after adoption, or frame as ecosystem security tooling. Later intakes Apr/Jul/Oct. | https://alpha-omega.dev/grants/how-to-apply/ |
| **Open Agentic Web Challenge (Devpost)** | $10,000+; $5k/$3k/$2k cash | **Jan 11 2027, 16:00 UTC** | Open-source agentic-web building blocks; video explanation must not be AI-generated. Fit moderate (browser-agent infra theme) — only if inkan-authority browser/MCP angle can be built honestly in time. | https://cognizant-agenticweb.devpost.com/ |
| **Open Technology Fund — Internet Freedom Fund** | $10,000–$900,000 contracts (ideal $50–200k) | Rolling concept notes; round deadlines Jan 1/Mar 1/May 1… | Internet-freedom / anti-censorship / surveillance angle required. inkan-authority fit weak unless reframed for at-risk users' agent safety — do not force it. | https://github.com/opentechfund/application-guide/blob/HEAD/section-2-for-applicants/general-funding-guidelines-and-guidance/README.md |
| **Sovereign Tech Fund** | >€50,000 commissions | No fixed deadline, ~6 months to start | **Not now:** established widely-used base tech, prototypes not funded. Revisit after adoption. | (aggregator-checked Dec 2026; verify on sovereign.tech) |
| **Prototype Fund** | Up to €47,500 individual / €95,000 team | Class 04 opens **Oct 1 2027**, closes Nov 30 2027 | **Ineligible:** Germany resident/taxed, formal application in German. Listed so it's ruled out, not chased. | https://www.prototypefund.de/en/application |
| **Ethereum Foundation ESP** | ETH by milestone, no published range | No Wishlist/RFP item open as of Dec 22 2026 | Nothing to apply to until item posts; Office Hours only. Watchlist. | https://blog.ethereum.org/2025/11/03/new-esp-grants |
| **TheDAO Security Fund Round 2** | Initiative goals $10k–$640k co-funding | Closes **Jan 31 2027** | Ethereum-security only; TheDAO-funded vote already over — new initiatives only raise from other backers. inkan-authority fit only via wallet/signing angle; low priority. | https://web3grant.com/grants/thedao-security-fund |

Recommended sequence (Domenic picks, each exact text approved separately):
1. ~~Fix LICENSE file + name check + rename~~ LICENSE added, name check done, public product renamed inkan-authority 2026-12-27 (see NAME-CHECK.md); repo rename + PyPI reservation still pending separate approval.
2. Record 90s demo (asset every application reuses).
3. FUTO microgrant email (rolling, smallest ask, fastest plausible money).
4. Frontier hackathon Jan 15–17 (demo + during-event increment; $400 track realistic).
5. GitHub Secure OSS Fund application (rolling; traction story improves after 3–4).
6. NLnet only if eligibility verified in writing; Alpha-Omega Q2/Q3 after users.

Budget sketch for asks (adjust per funder, Domenic approves numbers):
- FUTO $5,000: live GitHub/email drivers + phone approver + demo/docs.
- NLnet €20,000 (if eligible): separate-OS-user deployment, TLA+ I1–I5, outside review, conformance kit.
- GitHub $10,000: security hardening program as designed (training + tranches).

---

## 4. Exact post drafts — APPROVAL NEEDED, do not post as-is without Domenic's pick

### X / Threads (short)
> Sudo fixed all-or-nothing root in 1980. AI agents brought it back: approve a tool name once, anything runs.
>
> I built inkan-authority — approval signs the exact action, a separate driver executes only that, everything else denied and logged.
>
> Open source, 67 tests, attack suite included: github.com/taylorbandzgang-rgb/inkan

### X / Threads (demo version, post with video)
> Poisoned README tells my agent to email an attacker.
> Toy host: sent. inkan-authority: denied — recipient not in policy, reason shown.
> Approve the action, not the tool name.
> [video] github.com/taylorbandzgang-rgb/inkan

### Facebook / longer post
> I built inkan-authority, a small language. It's sudo-inspired: sudo solved all-or-nothing root with a named user, one command, policy, and a log. AI agent tools have the same structural flaw — approve a tool once and later commands run unprompted, approvals get forged, agents edit their own permissions.
>
> inkan-authority makes a handler only describe one write. A separate driver performs exactly what I signed — recipient, subject, body, all of it — or nothing. Replay denied. Tamper denied. Everything hash-chain logged.
>
> First policy gates my own operator: drafts auto, sends/posts/publishes need my exact approval.
>
> Prototype, honest limits in the README. 67 tests, two-minute quickstart: github.com/taylorbandzgang-rgb/inkan

### Show HN / Reddit r/programming style (only if Domenic picks)
Title: `Show HN: inkan-authority – exact-action authority for AI agents (sudo-inspired, MCP gateway)`
Body:
> MCP recommends a human who can deny tool calls; it doesn't enforce one. inkan-authority is a small language + MCP gateway where approval signs a hash of the whole action, a separate driver executes only that plan, and irreversible writes always need a human signature. Attack tests reproduce four approval CVE patterns (by-name approval, run-before-decision, forged confirmation, self-editing permissions) against a flawed toy host, then show them failing. Prototype limits stated plainly: local-sink drivers, CLI approver, prior art acknowledged. Looking for MCP server authors willing to wrap one write tool and tell me where it breaks.

### FUTO microgrant email draft (exact text, approval + amount pick needed)
Subject: `Microgrant application: inkan-authority — exact-action authority for AI agents`
> Hello FUTO grants team,
>
> I'm Domenic Lipoma, an independent developer in Georgia, USA. I built inkan-authority, an open-source (Apache-2.0) language and MCP gateway that gives users exact-action authority over AI agents: approval signs the whole action, a separate driver executes only that, everything else is denied and hash-chain logged. It's sudo's structural fix — named user, one command, policy, log — applied to agent tools, where approval-by-name and forged confirmations are recurring CVE patterns.
>
> Public prototype: github.com/taylorbandzgang-rgb/inkan — 67 tests, runnable attack suite, MCP adapter with policy autogen, dogfood case study gating my own operator's email/post/publish actions. Honest limits: local-sink drivers and CLI approver today.
>
> I'm applying for a $5,000 microgrant to ship live GitHub/email drivers, a signed phone approver, and a public demo + docs so small teams can adopt it without a platform console. Milestones and code stay public.
>
> Thank you for considering it,
> Domenic Lipoma

---

## 5. Asset checklist before any submit/post
- [x] Add Apache-2.0 `LICENSE` file — done locally 2026-12-27, publish pending Domenic approval
- [x] Name/trademark + package-name check — done 2026-12-27, bare "Inkan" crowded/PyPI taken; renamed public product to inkan-authority, `inkan` internal codename only (NAME-CHECK.md). Package-name search for `inkan-authority` found no exact hit 2026-12-27 — search evidence only, reserve/verify on PyPI at publish time
- [ ] Record 90s demo (script above), Domenic voice
- [ ] README top: demo video link + one-line ask (users, not money, on GitHub)
- [ ] Verify each funder's current rules/deadline on official page day of applying; disclose AI-assisted development where required
- [ ] Each application/post: exact text shown to Domenic, approved, then sent — approval for one does not transfer
