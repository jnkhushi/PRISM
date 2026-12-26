# Proposal: Streamlit UI ("Precision Noir") instead of React

**Status: Option B APPROVED (2026-12-07).** Recorded in TECH_STACK D-14, D-15, D-18; SYSTEM_ARCHITECTURE; SECURITY_THREAT_MODEL §5.1; REQUIREMENTS NFR-SEC-9. ZIP upload (§5) was not part of the approval and stays deferred.
The visual design was replaced on 2026-12-14 by "Obsidian Signal" and on 2026-12-25 by "Violet Refraction"; see [UI_NOTES.md](UI_NOTES.md). The decisions below still hold.
Written 2026-12-07. Streamlit facts were checked on docs.streamlit.io the same day (latest release 1.67.0, 5 Nov 2026; supports Python 3.11–3.15).

---

## 1. What exists today

| Part | State | Depends on the UI choice? |
|---|---|---|
| Engine modules (`prism.core`, `prism.github`, `prism.db`, `prism.api.authz`) | Built and tested | No. Plain Python, no UI code |
| FastAPI app (`prism.api.main`) | `/api/health` only | No |
| React scaffold (`frontend/`) | One status page, ~10 small files | Yes, it would be replaced |
| GitHub sign-in, sessions, CSRF (Phase 1) | Not built yet | **Yes**, see §3 |

So switching now is cheap: almost no UI code exists.

## 2. Facts that shape the decision

| Fact (Streamlit docs) | Consequence for PRISM |
|---|---|
| Community Cloud "handles all of the containerization"; the docs describe no way for an app to start Docker containers | The scanner sandbox (D-07, NFR-SEC-4: network-less Docker container) **cannot run on Community Cloud**. Neither can the worker process or Postgres. |
| `st.login` supports OpenID Connect only; "you can't use generic OAuth providers" | GitHub sign-in (FR-AUTH-1) is OAuth, not OIDC. `st.login` can't do it; PRISM must keep its own OAuth flow. |
| `st.context.cookies` is read-only; there is no API to set cookies | Streamlit can't set PRISM's HttpOnly session cookie. FastAPI must set it. |
| Community Cloud allows one private app per account, viewers invited by email; hosted in the US | A public demo is easy. A private deployment that handles private-repository code is limited and moves that code to another provider's infrastructure. |
| `st.html` sanitises with DOMPurify, runs no JavaScript by default, is not iframed | Styled static HTML is fine; repo-derived text must still go through `st.code` / `st.text` (escaped). |
| `st.fragment(run_every=…)` reruns part of a page on a timer | Live audit progress becomes polling every 1–2 s instead of Server-Sent Events. Fine at MVP scale. |
| Theme in `.streamlit/config.toml`: colours, fonts (self-hosted via static serving), `baseRadius`; `client.toolbarMode = "minimal"` hides the menu | Most of Precision Noir's design tokens can be set natively; the rest go in one injected `styles.css`. |

## 3. Options

**A. Streamlit imports the engine directly (no API).**
Simplest code, but the UI process would hold the database password and the GitHub App private key, sign-in and authorization would live in page code, and the API/worker split (D-01) is lost. **Not recommended.**

**B. Streamlit is a thin client of the FastAPI API (recommended).**
- New package `prism_ui/` with pages and the five reusable components. It imports only response models (Pydantic) and a small typed HTTP client. It never imports `prism.db`, `prism.github`, scanners or agents (an import-boundary test enforces this).
- FastAPI keeps GitHub sign-in, sessions, CSRF and authorization exactly as designed. Self-hosted, Caddy serves both on one origin (`/api` → FastAPI, `/` → Streamlit). The browser holds the HttpOnly session cookie, and Streamlit reads it (`st.context.cookies`) and forwards it server-to-server.
- **Community Cloud runs a clearly labelled demo only**: recorded demo data or public repositories, no scanner sandbox, a persistent "DEMO DATA" label. The real product runs on the VM from D-18.
- Cost: one extra process (Streamlit) beside API and worker.

**C. Keep React.**
Gives the most control over motion and polish, but Streamlit and Community Cloud compatibility were preferred.

## 4. What changes with option B

| Document | Change |
|---|---|
| TECH_STACK D-14 | React + Vite → Streamlit thin client (`prism_ui/`); React scaffold removed (recoverable from Git history) |
| TECH_STACK D-15 | SSE → API polling via `st.fragment(run_every=…)`; SSE endpoint kept optional |
| TECH_STACK D-18 | Add a Streamlit container behind Caddy; Community Cloud as demo-only target |
| SECURITY_THREAT_MODEL | Add: `unsafe_allow_html` only for PRISM's own CSS, never for repo-derived text; the Streamlit server holds a session cookie per viewer in memory |
| REQUIREMENTS | NFR-SEC-5 restated for Streamlit; demo-mode labelling requirement |
| ROADMAP | P1 UI tasks become Streamlit pages |

## 5. ZIP upload: a separate decision

The new UI brief asks for "ZIP upload and review initiation". The approved product audits **GitHub pull requests**, and that is not a styling change:

- A ZIP has no pull request, so there is no diff, base commit or head commit. "Introduced by this PR", DiffMap line mapping and PR-anchored evidence (P3) don't apply unless the user uploads **two** snapshots (base and head) or a patch file.
- It bypasses the GitHub App authorization model: anyone signed in could upload anything.
- Uploads are hostile input: zip bombs, path traversal and symlinks. The P2 extractor is designed for this, but limits must be set for uploads too.
- On Community Cloud, uploaded private code would be stored on that provider's US infrastructure.

Choices: (1) no ZIP upload for now; (2) ZIP upload as a **whole-snapshot scan** (no PR semantics, clearly labelled); (3) base + head ZIP pair, giving a diff without GitHub. Recommendation: (2) after P3, as a secondary input, never on Community Cloud with private code.

## 6. Design notes (for later, when UI work is authorised)

- Accent: **electric cyan** (proposed `#22D3EE` on near-black `#0A0B0D`, ~10.6:1 contrast). Acid green collides with the "verified / pass" verdict colour and with red–green colour-blindness confusions; cyan stays distinct from every verdict colour.
- What Streamlit can't animate natively: each rerun rebuilds elements, so CSS entrance animations replay on every rerun. There are no JS-driven transitions without a custom component, and no page transitions. Plan: CSS-only motion on stable containers, `prefers-reduced-motion` respected, no motion that depends on JavaScript.
