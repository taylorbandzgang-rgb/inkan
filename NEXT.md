# Inkan — more reasons to use it, and what to build next
2026-12-26 · Domenic · research note, not published

## One-line reason
MCP and agent frameworks recommend a human who can deny tool calls, but do not enforce it. Inkan is the enforcement layer: approval signs the exact action, a separate driver executes only that, everything else denied and logged.

## More reasons (evidence)

### 1. The protocol leaves the gap Inkan fills
- MCP tools are model-controlled; spec says there SHOULD always be a human in the loop able to deny, confirmation prompts SHOULD be presented — recommendation, not mandate, no specific interaction model required. https://modelcontextprotocol.io/specification/2025-06-18/server/tools
- Measured: ~90% of destructive MCP tools have no server-side confirmation; 32/41 popular hosts/SDKs have no approval step by default. https://arxiv.org/html/2611.02527v1
- Reason to use Inkan: put it in front of MCP write tools; host/server indecision becomes default-deny.

### 2. Approval failures keep recurring in real products
Patterns already in Inkan tests, plus newer shapes:
- Self-edit trust boundary: Kiro CVE-2026-10591 agent writes own MCP config; Cursor CVE-2026-26268 .git hooks; DeepSeek harness CVE-2026-82533 elevates to danger-full-access, prompts off. https://sh4dowcorp.com/blog/ai-agent-prompt-injection-mcp-tool-poisoning
- Approval switch reachable by model: gemini-mcp-tool CVE-2026-142216, model-name parameter injects --yolo flag, approvals off. Lesson quoted: approval model can reach is preference, not control. https://lazyconman.com/blog/gemini-mcp-tool-yolo-approval-bypass.html
- Fail-open policy: BaaRai CVE-2026-151926 rules fail to load = allow; incomplete denylist. Inkan default-deny + signed policy load answers both. https://valtersit.com/cve/CVE-2026-151926/
- Prefix approval: Ollama CVE-2026-102697 approved `git status` prefix + shell metachars = destructive command no re-prompt. Exact-hash grant kills prefix/name approval class. https://hermes-codex.vercel.app/cve/2026/cve-2026-102697
- Own host test 2026-12-26: Cline/Roo/Continue name-only MCP approval, LangGraph replay — patterns real, mostly fixed/public. Value = regression suite for next host.

### 3. Standards/guidance point at Inkan's design
- OWASP Excessive Agency LLM03:2026: root causes excessive functionality/permissions/autonomy; mitigations minimize tools/permissions, avoid open-ended tools, execute in user context, require user approval high-impact. https://genai.owasp.org/llm2026/llm032026-excessive-agency/
- Inkan maps 1:1: declared actions only, Selector/Data, no auto irreversible, approver signature, rate limits, audit log.

### 4. Market forming, crowded — wedge is small/reviewable
- Agent governance/control-plane market estimates ~$0.79–1.5B 2026 growing fast; Microsoft Agent 365, Okta/Google/IBM agent identity/gateways shipping 2026. Treat forecasts as vendor/analyst claims, not guaranteed. https://www.coherentmarketinsights.com/industry-reports/ai-agent-governance-and-control-plane-market
- Big vendors sell identity/observability consoles. Gap: tiny open-source exact-action gateway + attack tests a solo dev/small team can audit in an afternoon. Do not compete as platform.

### 5. Prior art gaps (honest)
- CaMeL/FIDES: information-flow/provenance strong, weaker/no signed human exact-plan grant, research systems not drop-in MCP gateway.
- Progent: privilege rules, policy may be model-updated/widened; tool-call phase focus.
- Cedar/Biscuit/Tenuo: policy/token primitives, no handler language, driver confinement, approval UX, attack suite.
- Framework HITL (OpenAI Agents SDK etc): approval inside same host/process agent can influence; serialization/replay risks.
- Inkan claim stays narrow: writes-as-data + Data cannot choose Selector + mandatory human grant irreversible + separate driver + runnable CVE-pattern tests. Not novel exact-approval alone.

### 6. Reasons beyond security
- Audit/compliance: who approved exactly what, hash-chained, policy version bound — dispute/insurance/regulator evidence.
- Blast-radius cap: rate limits, expiry, revoke principal/action/resource in one signature.
- Safer autonomy: auto only reversible+no-read; humans see few, meaningful asks — less approval fatigue.
- Portability: same policy language across file/mail/API/MCP drivers; agent vendor swap without re-trusting host.
- Insurance for Domenic's own stack: PDOGE operator actions, social posts, email sends gated exact-copy — already his rule, now code.

## What to build next — priority order

### P0 MCP adapter (demo + adoption wedge) — build first
Expose each Inkan action as MCP tool; unknown/write tools denied; approval via CLI/phone later. Poisoned-README demo through real MCP host (own setup). Success: stranger installs, wraps one write tool in <30 min.
Why first: MCP is where gap measured, hackathon/grant demo, no new language adoption needed upfront — generate action stubs from tool schema, operator fills rules.

### P1 Separate processes/users + real crypto
Planner/approver/driver/log separate OS users, Unix socket, `cryptography` Ed25519 constant-time, keys never in planner. Success: kill/compromise planner, driver still refuses unsigned/tampered.
Why: current one-process prototype cannot claim boundary; this makes I1–I8 real.

### P2 Drivers that matter
Order: filesystem create/append (done-ish), GitHub issue/PR/comment, email real SMTP, HTTP API with idempotency key, shell narrow commands (no open shell). Each driver: reversible? declaration, conditional write/hash check, UNKNOWN never auto-retry.
Why: reasons to use = covered actions; one driver = toy, three = tool.

### P3 Approver UX
Phone/second-device rendering from signed bytes, invisible-char escaping, diff view, expiry countdown, batch only identical-risk. Success: approval <10s, fatigue test.
Why: human is attack surface; bad UX = rubber stamp = no security.

### P4 Hardening/proof
TLA+ I1–I5, property/fuzz parser+protocol, mutation test (delete verification → test fails), outside review before real secrets, name/trademark check.
Why: submit credibility conferences/grants; after P0–P1 demo works.

### P5 Ecosystem
Policy examples library (email, GitHub, payments, PDOGE operator), stub generator from MCP/OpenAPI schema, conformance test kit other hosts run, comparison table vs CaMeL/FIDES/Progent/Cedar updated with runs not claims.

## Do not build yet
Multi-agent delegation, wallet signing (needs trusted display), general shell, loops/recursion, cloud console, token/marketplace. Each widens trusted code, dilutes exact-action claim.

## Submission angles
GitHub now (spec+tests), hackathon MCP demo P0, grant open test suite + security review P4, conference measured host study after P0/P1. No bounty claim from Inkan itself; private disclosure first for any new host bug.

## Risks
Crowded field, approval fatigue, nobody writes new language (mitigate stub generator), approver display compromise, remote API TOCTOU, allowed-action data leak out of scope v0.1.
