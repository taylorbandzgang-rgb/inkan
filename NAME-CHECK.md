# Inkan name / trademark / package check

Checked 2026-12-27 (web search only; **not legal advice**, no USPTO/EUIPO
register search was completed — see Limits). Nothing published from this check.

## Verdict: do not launch/apply for grants under bare "Inkan" without a rename decision

The name is crowded in software, and the exact PyPI name is already taken by
an unrelated project. Keeping `taylorbandzgang-rgb/inkan` as a prototype repo
is low-risk; presenting "Inkan" as a product/grant applicant invites confusion
with at least four live software uses, one of them in the same MCP/agent space,
and one a trust/authentication company — the closest semantic neighbour to
exact-action authority.

| Surface | Finding | Impact |
|---|---|---|
| **PyPI `inkan`** | **Taken.** "Fast, stable uniform cubic B-spline Kolmogorov-Arnold Network layers for PyTorch" (`pip install inkan`, import `inkan`, github.com/NAVEENMN/inkan). | **Blocker.** Cannot publish this project to PyPI as `inkan`; `pip install inkan` installs someone else's ML library. Install docs must never say that. |
| PyPI `inkan-standard` | Taken: "Inkan Standard — BRC-145" content-anchor/seal verification, Apache-2.0 verify path. Its page explicitly notes the unrelated PyPI `inkan`. | Adjacent trust/seal semantics; confusion risk. |
| **npm** | Plain `inkan` not found as a package in search; scoped uses live: `@inkanjs/inkan` (Node API framework, CLI command `inkan`, "npm keeps the plain name `inkan` free of look-alikes"), `@tilaven/inkan` (ADR/RFC docs site, `inkan` binary, **has an `inkan mcp` MCP server**), `inkan-standard` (JS port of above). | CLI-name collision (`inkan` command, `inkan mcp`) with two other dev tools. |
| **crates.io `inkan`** | Taken: Rust CLI for git commit-message templates (`cargo install inkan`, xsv24/inkan). | CLI-name collision again. |
| **Company / product "Inkan"** | Barcelona company MIMESIS CONTENTS, S.L. (founded 2019/2020): authenticity/traceability platform — blockchain + AI deepfake detection, certified email, API/SDK, Google Play app `com.inkan`, inkan.media / inkan.news. | Same trust/authentication neighbourhood; highest trademark-confusion risk of the list. |
| Other software "inkan" | Mizuchi Labs `inkan`: offline license-key ledger (signing keys, Stripe→keys), Apache-2.0 self-host; CBB Inkan: eMule signed-file authentication (frozen). | More signing/authentication uses of the word. |
| Domains found in use | inkan.media, inkan.news (Mimesis), useinkan.dev (@tilaven/inkan). inkan.dev / inkan.io availability **not verified**. | No obvious clean domain. |
| Trademark registers | Web search surfaced no clear USPTO "INKAN" software registration (hits were INKA WASI restaurant marks owned by Inkan Group, LLC, and Japanese seal-registration pages — *inkan* 印鑑 is the generic Japanese word for a personal seal). EUIPO eSearch/TMview was **not** queried directly. | Inconclusive, not clearance. A generic foreign word is also weak as a mark. |

## Why this matters for Domenic's next steps

1. **Grants (FUTO / GitHub Secure OSS / NLnet):** reviewers searching "Inkan"
   land on the Spanish authenticity company, the PyPI ML package, or the MCP
   docs tool — not this project. That reads as either confusion or riding a
   name. Rename (or a clearly qualified name) before applying.
2. **Install story:** the one-command story cannot be `pip install inkan`
   (taken) — a qualified distribution name is required regardless of branding.
3. **MCP space specifically:** `@tilaven/inkan` already ships `inkan mcp`;
   two MCP tools with the same command name is a support/confusion trap.

## Recommendation (Domenic's decision, not made here)

- **Preferred:** rename the public product before any grant/post, keep
  "inkan" only as the internal codename / policy-file extension if desired.
  Pick a coined name, then re-run this check (PyPI, npm, crates, GitHub,
  domain, USPTO TESS + EUIPO eSearch) on the finalist *before* announcing.
- **Minimum if keeping the name:** qualified everywhere —
  e.g. distribution `inkan-authority` (searched 2026-12-27: no package hit
  found for `inkan-authority` / `inkan-gate` / `inkan-mcp`, but that is
  absence in search results, **not** verified availability), repo/title
  "Inkan — exact-action authority by Domenic Lipoma", and a README
  disambiguation line ("not affiliated with Inkan by Mimesis Contents,
  InKAN on PyPI, @inkanjs/inkan, or @tilaven/inkan").
- Either way: do not use the 印鑑 seal imagery/logo of the other projects,
  and get a real trademark search (attorney or USPTO/EUIPO registers)
  before spending on branding, a domain, or a grant application under the name.

## Sources (verbatim URLs from 2026-12-27 search)

- PyPI `inkan` (InKAN): https://pypi.org/project/inkan/0.5.2/
- PyPI `inkan-standard`: https://pypi.org/project/inkan-standard
- npm `@inkanjs/inkan`: https://npm.io/package/@inkanjs/inkan
- npm `@tilaven/inkan` / useinkan.dev: https://useinkan.dev/introduction/
  and its MCP server: https://useinkan.dev/ai/adr/0005-mcp-server-for-agents/
- npm `inkan-standard`: https://npm.io/package/inkan-standard
- crates `inkan`: https://lib.rs/crates/inkan
- Mizuchi Labs inkan: https://mizuchi.dev/projects/inkan/
- Inkan by Mimesis Contents: https://inkan.media/terms-conditions/ ,
  https://play.google.com/store/apps/details?id=com.inkan&hl=en&gl=ar ,
  https://startupshub.catalonia.com/startup/barcelona/inkan/5412
- CBB Inkan: https://www.codebuildingblocks.com/Inkan/
- EUIPO search tools (for the follow-up register check):
  https://www.euipo.europa.eu/en/search-ip

## Decision applied 2026-12-27

Domenic picked **inkan-authority** as the public product name; `inkan`
stays as the internal codename (module, `.inkan` policy files, legacy CLI
alias). README, `pyproject.toml` (distribution name + `inkan-authority`
console script, `inkan` alias kept), and `MONEY.md` drafts updated
locally; nothing published, repo not renamed.

Package-name availability re-searched 2026-12-27 (`PyPI inkan-authority
package`, `"inkan-authority" software package`, `npm inkan-authority
crates.io inkan-authority`): **no exact `inkan-authority` package hit**
on PyPI/npm/crates in search results — hits were the crowded bare-`inkan`
projects above plus unrelated `*-authority` packages. That is search
evidence only, **not** verified registry availability or trademark
clearance; verify/reserve on PyPI (and npm/crates if ever used) at
publish time, and do the register searches below before branding spend.

## Limits

Search-engine check only, 2026-12-27. No direct USPTO TESS, EUIPO eSearch
plus/TMview, WIPO Global Brand Database, domain-registrar, or app-store
search was completed; absence of a hit above is not clearance.
