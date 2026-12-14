# UI notes: Streamlit thin client, "Obsidian Signal"

Status: Phase 1 pages built (2026-12-07); review pages built (2026-12-11, decisions D1–D4);
visual redesign "Obsidian Signal" (2026-12-14), which replaced "Precision Noir".
Decision record: TECH_STACK D-14 and [PROPOSAL_STREAMLIT_UI.md](PROPOSAL_STREAMLIT_UI.md)
(Option B). What is built overall: [CURRENT_STATUS.md](CURRENT_STATUS.md).

## What exists now

| Page | Route | Source |
|---|---|---|
| Landing and sign-in | `/` while signed out | `views.landing` |
| Repositories (installations, access check time, search, rows, table view) | `/` | `views.repositories_view` |
| Open pull requests (search, state filter, rows, table view) | `/?repo=<id>` | `views.pulls_view` |
| Pull request detail (scope, coverage bar, changed files) | `/?repo=<id>&pr=<n>` | `views.pull_view` |
| Sample pull request (fixture, diff, Start review) | `/?view=sample` | `review_views.sample_view` |
| Review progress (stepper from real events, scanners, toolchain, event log, not checked) | `/?view=review&audit=<id>` | `review_views.review_view` |
| Findings (filters, search, list beside the investigation panel) | `/?view=findings&audit=<id>&finding=<id>` | `review_views.findings_view` |
| Export (JSON and Markdown downloads, Markdown shown as source) | `/?view=export&audit=<id>` | `review_views.export_view` |
| Dashboard (the user's reviews) | `/?view=dashboard` | `review_views.dashboard_view` |
| Evaluation (readiness, planned comparison; no runs, no metrics) | `/?view=evaluation` | `views.evaluation_view` |

Navigation lives in the URL, so pages can be bookmarked and the back button works. Bad
`repo`/`pr` values show "This link is not valid" and the API is not called. Without
`audit=<id>`, review pages show the newest review, or "No review has run yet".

Review pages only display what the API returns; they compute nothing but counts. A running
review refreshes every 2 seconds (`st.fragment(run_every=2)`) until it reaches a final state.
Partial reviews say "Review completed with gaps" and list why; failed reviews show the
reason. Fixture reviews carry a "Fixture review: not a GitHub pull request" badge, and the
scanner mode (Docker or a replayed recording) is stated on the progress page.

The GitHub pull request page keeps Start review disabled, explaining that GitHub reviews need
the GitHub App, and links to the sample pull request instead.

Verdicts: `prism_ui/verdicts.py` maps the engine's statuses to display labels (VERIFIED →
CONFIRMED, NEEDS_HUMAN_REVIEW → NEEDS_REVIEW, UNCERTAIN → INCONCLUSIVE, REJECTED → REJECTED).
An unknown status is shown as INCONCLUSIVE with its raw value, never guessed.

Demo mode (`PRISM_UI_DEMO_MODE=true`, `prism_ui/demo.py`): fictional `example-org` data in the
API's exact shapes, served in-process through the same typed client, plus the review routes
from `prism/review/demo_backend.py`, which run the real engine with the scanner step replayed
(decision D1). A DEMO DATA banner sits on every page. `demo.py` is the only UI file allowed to
import anything from `prism` beyond the API schemas, and the boundary test checks that the
engine it imports reaches nothing outside `prism.review`. Deployment: [DEPLOYMENT.md](DEPLOYMENT.md).

Still to come: triage (P3), verification evidence from the verifier agent (P6), evaluation (P7).
ZIP upload is deferred (not approved; see the proposal).

## Components (`src/prism_ui/components.py`)

Badge, metrics strip, coverage bar, verdict bar, severity bars, page and section headers,
notice, empty state, hero and product flow, verdict badge and legend, pipeline stepper
(including a "Done with gaps" state), clickable row, evidence band. Rules they follow:

- Every state has an icon and a text label as well as a colour (✓ ok, ! warning, ✕ danger,
  ◆ info, ○ neutral, ◌ not covered).
- A clickable row is an invisible button stretched over plain text. Its accessible name is only
  "Open <kind> <number>", so repository and scanner text never reaches a Markdown label. Each
  list also has a sortable table under "Table view".
- "About this kind of finding" is general guidance written for PRISM (`guidance.py`), keyed by
  category. The page says so, and it is never presented as scanner output or as a fix.
- A missing value is shown as "—" with "Unavailable: reason", never as 0.
- A coverage bar never hides missing data. The part GitHub did not return is labelled
  "Not covered" with its count. Covered segments have at least 3:1 contrast against the
  empty track, so the two never look alike.
- The pull request page says "Reviews of GitHub pull requests are not available yet … Nothing
  here has been scanned." No wording suggests a PR was checked or is safe.
- Review pages never say "secure" or "passed". Zero findings is stated as "not a statement
  that the code is secure".

## Security rules (NFR-SEC-9, enforced by `tests/test_ui_boundary.py`)

- `prism_ui` reaches PRISM only over HTTP. From `prism` it may import only
  `prism.api.schemas`. It has no database, GitHub, crypto or config access, so it holds no
  secrets.
- Raw HTML is built only in `components.py` and `theme.py`, from PRISM-owned values, and every
  interpolated value is escaped. `st.html` is sanitised by Streamlit (DOMPurify) as a second
  layer.
- Text from GitHub (PR titles, branch names, logins, file names) is shown only with `st.text`,
  `st.code` or `st.dataframe`. These render plain text. Calls that render Markdown
  (`st.caption`, `st.button`, `st.markdown`, …) get string literals only, because a branch
  named `www.example.com/x` would otherwise become a link.
- Outbound links are shown only if they start with `https://github.com/`.
- The `prism_session` cookie is forwarded to the API only if it matches the session-ID
  format; redirects are not followed.
- `?login_error=` codes map to fixed messages. Unknown codes are never echoed.

## Theme

- Tokens: CSS variables at the top of `src/prism_ui/static/styles.css`; Streamlit's own theme
  in `.streamlit/config.toml` uses the same hex values (a test checks they match).
- Contrast: `tests/test_ui_theme.py` computes WCAG 2.2 contrast from the CSS itself. It
  composites translucent layers the way the browser paints them. Every text colour is at least
  4.5:1 on every background it can sit on.
- Fonts: system font stacks (Segoe UI Variable / SF Pro / Inter, and Cascadia Code /
  JetBrains Mono for code). No web fonts are downloaded, so there is no third-party font
  request and nothing to license or host. Self-hosted fonts via Streamlit static serving
  remain possible later.
- Streamlit chrome: `toolbarMode = "minimal"`, sidebar navigation hidden, error details
  hidden from viewers (`showErrorDetails = "none"`), usage statistics off.

## Motion: what Streamlit can and cannot do

- Every interaction reruns the script and rebuilds the elements, so CSS entrance animations
  replay on each rerun. PRISM uses one short rise (`prism-rise`). It moves but never fades, so
  text stays readable where animations are paused (a test checks this). The only loop is the
  pulse on a stage that is running.
- `st.html` runs no JavaScript, so there are no JS-driven transitions, scroll effects or
  page transitions. Getting them would need a custom component (an iframe with its own
  JS). That is out of scope because it widens the attack surface.
- Hover and focus transitions are CSS only.
- `@media (prefers-reduced-motion: reduce)` turns animation and transitions off.
- Live progress (P2) will use `st.fragment(run_every=…)` polling (D-15), not animation.

## Accessibility

- Keyboard: Streamlit's widgets are keyboard-operable; `:focus-visible` shows an indigo outline,
  drawn around the whole row for clickable rows.
- The coverage bar has `role="img"` and an `aria-label` that lists every count, including
  "Not covered".
- Responsive rules for narrow screens are in `styles.css`. Checked in demo mode at
  390, 768, 820, 1280 and 1440 px wide (2026-12-14).

## Running

```powershell
uv run prism-api   # terminal 1
uv run prism-ui    # terminal 2, http://127.0.0.1:8501
```

Settings (`PRISM_UI_` prefix): `PRISM_UI_API_URL` (server-to-server) and
`PRISM_UI_PUBLIC_API_URL` (the browser's sign-in link). In production both sit behind one
origin (D-18), so the session cookie reaches both.
