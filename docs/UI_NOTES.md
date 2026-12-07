# UI notes: Streamlit thin client, "Precision Noir"

Status: Phase 1 pages built (2026-12-07). Decision record: TECH_STACK D-14 and
[PROPOSAL_STREAMLIT_UI.md](PROPOSAL_STREAMLIT_UI.md) (Option B).

## What exists now

| Page | Route | Source |
|---|---|---|
| Landing and sign-in | `/` while signed out | `views.landing` |
| Repositories (installations, access check time, repository table) | `/` | `views.repositories_view` |
| Open pull requests | `/?repo=<id>` | `views.pulls_view` |
| Pull request detail (scope, coverage bar, changed files) | `/?repo=<id>&pr=<n>` | `views.pull_view` |

Navigation lives in the URL, so pages can be bookmarked and the back button works. Bad
`repo`/`pr` values show "This link is not valid" and the API is not called.

Also in the top navigation: Dashboard, Review progress, Findings, Evaluation, Export
(`/?view=...`). Their backends don't exist yet, so each page says what it will show and which
phase brings it. They show no numbers ("Unavailable: reason" instead) and call no API.
The landing page has the Start review button, the Intake → Manifest → Verify → Verdict flow,
the verdict legend and "What PRISM does not claim".

Verdicts: `prism_ui/verdicts.py` maps the engine's statuses to display labels (VERIFIED →
CONFIRMED, NEEDS_HUMAN_REVIEW → NEEDS_REVIEW, UNCERTAIN → INCONCLUSIVE, REJECTED → REJECTED).
An unknown status is shown as INCONCLUSIVE with its raw value, never guessed.

Demo mode (`PRISM_UI_DEMO_MODE=true`, `prism_ui/demo.py`): fictional `example-org` data in the
API's exact shapes, served in-process through the same typed client. A DEMO DATA banner sits on
every page, and the demo contains no findings or metrics. Deployment: [DEPLOYMENT.md](DEPLOYMENT.md).

What each later-phase page will become:

| Brief item | Arrives with |
|---|---|
| Audit progress pipeline (pipeline stepper) | P2 (job queue, audit state machine) |
| Findings list, dashboard | P2 (scanner findings) |
| Evidence viewer, verdict badge | P4 (verification) |
| Evaluation page | P7 |
| JSON / Markdown export | P5 (reports) |
| ZIP upload | Deferred (not approved; see the proposal) |

The verdict colour tokens already exist in `styles.css` so later components use the same
palette.

## Components (`src/prism_ui/components.py`)

Badge, stat card, coverage bar, section header, notice, top bar, hero. Rules they follow:

- Every state has an icon and a text label as well as a colour (✓ ok, ! warning, ✕ danger,
  ◆ info, ○ neutral, ◌ not covered).
- A missing value is shown as "—" with "Unavailable: reason", never as 0.
- A coverage bar never hides missing data. The part GitHub did not return is labelled
  "Not covered" with its count. Covered segments have at least 3:1 contrast against the
  empty track, so the two never look alike.
- The pull request page says "Auditing is not available yet … Nothing has been scanned." No
  wording suggests a PR was checked or is safe.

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
  replay on each rerun. PRISM uses one short fade/rise (`prism-rise`, 180 ms) and nothing
  that loops.
- `st.html` runs no JavaScript, so there are no JS-driven transitions, scroll effects or
  page transitions. Getting them would need a custom component (an iframe with its own
  JS). That is out of scope because it widens the attack surface.
- Hover and focus transitions are CSS only.
- `@media (prefers-reduced-motion: reduce)` turns animation and transitions off.
- Live progress (P2) will use `st.fragment(run_every=…)` polling (D-15), not animation.

## Accessibility

- Keyboard: Streamlit's widgets are keyboard-operable; `:focus-visible` shows a cyan outline.
- The coverage bar has `role="img"` and an `aria-label` that lists every count, including
  "Not covered".
- Responsive rules for narrow screens are in `styles.css`. Checked at 800 px and 1440 px wide.

## Running

```powershell
uv run prism-api   # terminal 1
uv run prism-ui    # terminal 2, http://127.0.0.1:8501
```

Settings (`PRISM_UI_` prefix): `PRISM_UI_API_URL` (server-to-server) and
`PRISM_UI_PUBLIC_API_URL` (the browser's sign-in link). In production both sit behind one
origin (D-18), so the session cookie reaches both.
