# Phase 0 research: scanner rule licences (O2) and LLM provider data terms (O3)

Checked on **2026-12-07** by reading the public pages listed below. These are summaries, not legal advice. Re-check before any commercial launch, because terms change.

---

## O2: Semgrep / Opengrep licensing

### Facts found

| Item | Licence | Source |
|---|---|---|
| Semgrep CE engine | LGPL-2.1 | github.com/semgrep/semgrep, docs.semgrep.dev/licensing |
| Semgrep registry rules (`semgrep/semgrep-rules`) | **Semgrep Rules License v1.0** (not an open-source licence), last updated 13 Dec 2024 | semgrep.dev/legal/rules-license |
| Third-party rules in the registry | Each keeps its source repository's licence (e.g. Trail of Bits rules are AGPL-3.0) | docs.semgrep.dev/licensing |
| Opengrep engine | LGPL-2.1. Fork of Semgrep 1.100.0, backed by several security vendors. Active: release 2.1.0 on 2026-11-25 | github.com/opengrep/opengrep |

Key terms of the Semgrep Rules License:
- Use is allowed **for your own internal business purposes**.
- It forbids distributing the rules or making them available to others as a service. Semgrep's licensing docs add that vendors cannot use Semgrep-maintained rules in competing products or SaaS offerings.
- Academic and non-commercial use are **not explicitly addressed**.

### Not verified
- Whether Opengrep ships, or points to, its own rule set under a more permissive licence.
- The LICENSE files themselves were not opened. The licence names come from the repository pages and the docs.

### What this means for PRISM
- **Running PRISM only for yourself** (your own repositories, a portfolio, an evaluation you run yourself) most likely counts as internal use of the registry rules. "Internal business purposes" is not defined for academic work, so that point is uncertain.
- **Offering PRISM to other people as a hosted service** while running Semgrep registry rules would be "making them available to others as a service", which the licence forbids.

### Recommendation
Use the **Opengrep engine** (LGPL, active). Take rules only from sources whose licence is checked one rule source at a time and permits PRISM's intended use. If no suitable permissive Python rule set exists, write a small PRISM-owned rule pack for the MVP's focus classes, and record each rule's origin in the scanner image's manifest. Bandit (Apache-2.0) keeps Python coverage meanwhile. This choice holds whether or not PRISM is later offered to others.

**Decision (2026-12-07):** it is unsure whether PRISM will be offered to others, so the recommendation above applies: **Opengrep**, with licence-checked or PRISM-owned rules, and no Semgrep registry rules.

Follow-up for Phase 2: find Python security rule sources with permissive licences (and check whether Opengrep publishes one). Record each rule source's licence in the scanner image manifest.

**Done (2026-12-11):** the scanner image uses only a PRISM-owned rule pack (`scanners-image/rules/prism-python.yml`, MIT, three rules written for PRISM). No third-party or Semgrep registry rules are included. Origins are recorded in `scanners-image/README.md`.

---

## O3: Anthropic API data use and retention (first-party commercial API)

> **Status: NOT APPROVED.** These terms are not treated as accepted.
> Until they are approved, **no real private-repository code may be sent to the API**, in development or in tests (see §O3.7).

**Date checked:** 2026-12-07. Pages were read on that date; the facts below are summaries. Terms change, so re-check before approval if much time has passed, and again before any launch to other users. This is not legal advice.

### O3.1 Official sources read

| # | Source | Date shown on the page |
|---|---|---|
| S1 | [Commercial Terms of Service](https://www.anthropic.com/legal/commercial-terms) | Effective 17 Jun 2025 |
| S2 | [API and data retention (Claude Platform Docs)](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention) | No date shown |
| S3 | [How long do you store my organization's data?](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data) | Updated 1 Jul 2026 |
| S4 | [Is my data used for model training?](https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training) | Updated 18 Aug 2026 |
| S5 | [Data retention practices for Covered Models](https://privacy.claude.com/en/articles/15425996-data-retention-practices-for-covered-models) | Policy effective 9 Jun 2026 |
| S6 | [I have a zero data retention agreement… what products does it apply to?](https://privacy.claude.com/en/articles/8956058-i-have-a-zero-data-retention-agreement-with-anthropic-what-products-does-it-apply-to) | 15 Oct 2026 |

### O3.2 Is submitted source code / prompt content used for training?

- **Not by default.** The contract says Anthropic may not train models on Customer Content from the Services (S1 §B). The help article says inputs and outputs from commercial products, including the Anthropic API, are not used for training by default (S4). The platform docs say retained data is never used for training without the customer's express permission (S2).
- **Exceptions (S4):** data you explicitly submit as feedback or a bug report (kept up to 5 years), or data you otherwise choose to let Anthropic use. PRISM will never submit feedback through the API, so neither exception applies to PRISM's traffic.
- Source code is not mentioned separately. It is ordinary prompt content and is covered by the same rules.
- **Not stated on any page read:** whether content flagged by safety systems can be used for training.

### O3.3 Retention and deletion

- **Default (S3):** API inputs and outputs are automatically deleted from Anthropic's backend **within 30 days** of receipt or generation.
- **Conflicting wording:** S2 says conversation content "is not retained by default" for API features that don't need storage. S3 states the 30-day window. Neither was reconciled, so **PRISM's opt-in text uses the more conservative statement: deleted within 30 days.**
- **Stated exceptions (S3):** features with storage you control (e.g. Files API, which PRISM does not use), separately agreed terms (e.g. ZDR), Usage Policy enforcement, and legal requirements.
- **Feature-specific retention (S2):** Message Batches keep data for 29 days and the code-execution tool for up to 30 days. PRISM's design uses neither.
- **Deletion on request:** there is no self-serve deletion for API calls. The contract says Confidential Information (which includes Customer Content, S1 §E.1) is destroyed promptly on request, except where law requires retention or in automated backups (S1 §E.4). S2 says non-ZDR deletion is arranged through an account representative.
- **Ownership (S1 §B):** the customer keeps rights to inputs and owns outputs.

### O3.4 Safety-related retention exceptions

- If automated trust-and-safety systems **flag** a request as a possible Usage Policy violation, inputs and outputs may be kept **up to 2 years**, and classifier scores **up to 7 years** (S3).
- **ZDR does not override this.** Even with ZDR or HIPAA arrangements, data may be retained where law requires it or where it was flagged (S2).
- Human review: for Covered Models, staff can read retained content only through a controlled, logged path, mainly for flagged content (S5). For other models, none of the pages read describes when staff may review API content.
- **Relevance to PRISM:** security-analysis prompts discuss vulnerabilities and attack paths, so some requests may be flagged even though PRISM's use is defensive (roadmap risk R2). Any flagged audit content could be kept for up to 2 years. This is the most important caveat for private code.

### O3.5 Zero Data Retention (ZDR): availability and eligibility

- **Arrangements (S2):** Legacy ZDR, HIPAA readiness (requires a signed Business Associate Agreement), and Enterprise Frontier Safeguards ZDR (marked beta).
- **How to get Legacy ZDR:** contact Anthropic sales. Approval is case by case and enabled per organization (S2, S6). It is not a self-serve setting.
- **What Legacy ZDR covers (S2):** the Messages and Token Counting APIs for eligible features: prompt caching, structured outputs (where a small technical artifact is kept briefly), thinking, citations and others. Anthropic does not store prompts or responses at rest after the response is returned.
- **What it does not cover (S2):** the Files API, Message Batches, the code-execution tool, programmatic tool calling, Agent Skills, the MCP connector, Message threads, Managed Agents (except self-hosted), web search/fetch with dynamic filtering, the Claude Console/playground, and the flagged-content exception in §O3.4.
- **Covered Models (S2, S5):** Claude Fable 5 / 5.1 / 5.2 and Claude Mythos 5 / 5.1 / 5.2 require 30-day retention and are unavailable under Legacy ZDR unless Anthropic expressly authorizes them. **Claude Opus 5.5, PRISM's chosen model, is not named as a Covered Model** on the pages listed above. The separate Covered Models list page was not checked, so treat that as likely but unconfirmed.
- PRISM's planned API features (Messages API, structured outputs, prompt caching, token counting, client-side tools) all appear ZDR-eligible in S2, so a later move to ZDR would not force a redesign.

### O3.6 What this means for PRISM users whose private repositories are audited

1. **Data leaves their control.** Selected code from their repository (changed code plus related context, with detected secrets redacted) is sent to Anthropic, a third party.
2. **Training:** under the commercial terms it is not used for training by default.
3. **Provider retention:** normally deleted within 30 days. If safety systems flag the content, it may be kept up to 2 years, even under ZDR.
4. **PRISM's own retention** is separate: raw LLM payloads for 30 days, and findings with code snippets until the user deletes the audit (REQUIREMENTS §2.6).
5. **ZDR** would require PRISM's operator to hold a ZDR agreement with Anthropic. The MVP will not have one, so users must not be told their code is "never stored".
6. **Secret redaction is best-effort.** Secrets that Gitleaks misses would reach the provider (threat TH-09).
7. **Consent:** the per-repository opt-in (NFR-SEC-7) must state points 1–6 in plain language, link sources S1–S4, and record who accepted and when.
8. **Organisational policies:** some organisations forbid sending private code to external AI providers. The opt-in text should tell users to check their own policy before accepting.

### O3.7 Development rule until O3 is approved

- **No real private-repository code is sent to any LLM API**, in development, in tests or in evaluation runs.
- Allowed before approval: unit tests using recorded or fake LLM responses, and (only after O3 is approved separately) public open-source repositories or code written for testing.
- Enforcement is planned in code: the LLM client will be disabled unless `PRISM_LLM_ENABLED=true` is set (REQUIREMENTS NFR-SEC-8). It is built in Phase 4, and Phase 4 cannot start before O3 is decided.

**Decision needed:** approve or reject these terms for PRISM's use, and decide which repositories (the maintainer's own, public ones, customers' private ones) may be audited with LLM analysis.
