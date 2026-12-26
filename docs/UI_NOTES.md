# UI notes: Streamlit thin client, "Violet Refraction"

Status: Phase 1 pages built (2026-12-07); review pages built (2026-12-11, decisions D1–D4);
visual redesign "Violet Refraction" (2026-12-25), which replaced "Obsidian Signal".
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
| Findings (filters, search, three-pane desk) | `/?view=findings&audit=<id>&finding=<id>` | `review_views.findings_view` |
| Export (JSON and Markdown downloads, Markdown shown as source) | `/?view=export&audit=<id>` | `review_views.export_view` |
| Dashboard (verdict totals, latest review, open findings, activity, repositories, history, scanners) | `/?view=dashboard` | `review_views.dashboard_view` |
| Evaluation (measured results, weak spots, planned comparison) | `/?view=evaluation` | `views.evaluation_view` |

Navigation lives in the URL, so pages can be bookmarked and the back button works. Bad
`repo`/`pr` values show "This link is not valid" and the API is not called. Without
`audit=<id>`, review pages show the newest review, or "No review has run yet".

Review pages only display what the API returns; they compute nothing but counts. A running
review refreshes every 2 seconds (`st.fragment(run_every=2)`) until it reaches a final state.
Partial reviews say "Review completed with gaps" and list why; failed reviews show the
reason. Fixture reviews carry a "Fixture review: not a GitHub pull request" badge, and the
scanner mode (Docker or a replayed recording) is stated on the progress page.

On a server with a GitHub App, the pull request page starts a real review. In the demo its Start
review button is disabled, because the pull request is fictional, and it links to the sample.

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

Badge, metrics strip, spectrum, severity dial and bars, activity chart, coverage and verdict bars,
meter, page and section headers, notice, empty state, hero, showcase and product flow, verdict badge, plate
and legend, decision trail, pipeline stepper (including a "Done with gaps" state), scanner tiles,
clickable row, evidence band. Rules they follow:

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
- No wording on a pull request page suggests it was checked or is safe before a review ran.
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

## Design: "Violet Refraction"

- One idea carries the product: a claim falls into a prism and lands on one of four verdicts. The
  landing page, the dashboard and the review page share that drawing (`components.spectrum`).
  Each ray is as wide as its real count. Before a verdict exists the rays are dark and the counts
  show "—".
- Frame: one command bar across the window, no sidebar, so every page has the full width. Below
  1380 px it takes two rows. On small screens the page names scroll sideways.
- Landing: the headline's light falls onto the sample pull request, shown as the engine reports
  it. `tests/test_ui_showcase.py` runs the engine and fails if the landing copy differs.
- Dashboard: the verdict board, a findings table beside the severity dial, then activity,
  reviews, scanners and repositories.
- Findings: three panes in one frame. Left, what was reported, grouped by whether this pull
  request added it. Middle, the committed lines and how to fix them. Right, the verdict and every
  step that led to it. Stacked on small screens, the verdict comes before the code.
- Violet means PRISM itself (selection, primary action, work in progress). Red, amber, blue and
  grey mean verdicts. Red, orange, yellow and green mean severity.
- Each verdict has its own shape as well as its colour: CONFIRMED is a solid plate, NEEDS_REVIEW
  is outlined, INCONCLUSIVE is dashed and REJECTED is faint. The four colours were checked for
  colour-vision deficiency.
- The severity dial points at the highest severity still open. It is a level, not a score:
  PRISM has no risk score, so the page does not show one.
- In a finding, the verdict plate ("Decided by fixed rules") is the loudest element. Scanner
  messages sit in the last tab and are labelled as a claim. The AI verifier is shown as not run.
- The two drawings are SVG files in `static/`. Streamlit's sanitiser removes SVG tags from
  HTML, so `theme.py` embeds them in the stylesheet as data URIs.

## Motion

- `st.html` runs no JavaScript, so all motion is CSS, mostly `transform` and `opacity`. Drawing
  effects needed no new dependency.
- A page's blocks settle in once per page change. Streamlit reuses page elements, so the page
  container alternates between two identical animations (`session.visit`), which restarts them.
  Filtering, typing and other reruns on the same page do not replay the entrance.
- Movement stands for news. On a review, only stages whose recorded state changed since the last
  refresh move, and the finishing light plays only if the review ended while the person watched.
  Opening an old review plays neither (`review_views._news`, tested).
- Loops run only while something is really happening: the thin loading beam, the running stage
  and the prism of a running review.
- Numbers count up in CSS over the real number, which is always in the page as text. Values of
  1,000 and more do not animate, because CSS counters have no thousands separator.
- Text entrances never start at zero opacity, so pages are readable where animations are paused.
- Scroll motion uses the browser's own `animation-timeline: view()`, with no script. Each block is
  tied to its place in the window, so scrolling up runs the same path backwards, a rerun cannot
  restart it, and the scroll position is never touched. Browsers without it show the page at rest.
- Drawings of numbers do not follow the scrollbar, because half-way they would show a wrong length.
  Where `animation-trigger` exists (Chrome, Edge) they wait until they are on screen and play once.
  Elsewhere they play when the page opens.
  They wait only while the page scrolls. In a window that shows the whole page the browser stops
  tracking positions, and removing the trigger does not release a waiting drawing. So after 0.7 s
  they switch to a second name for the same animation (`…-fit`). On paper nothing animates.
- Long lists and tables move as one block. Contents of fold-outs and whatever the keyboard is on are
  always fully visible.
- A page comes in from the side it has in the navigation (`session.entrance`) and starts at its top.
- The logo is a button over the whole mark. It opens `?view=home`, the same landing page signed-out
  visitors see, and keeps the session.
- `prefers-reduced-motion: reduce` turns every animation and transition off.
- Code is shown without ligatures, so `!=` and `->` look exactly as committed.

## Accessibility

- Keyboard: Streamlit's widgets are keyboard-operable; `:focus-visible` shows a violet outline,
  drawn around the whole row for clickable rows.
- The coverage bar has `role="img"` and an `aria-label` that lists every count, including
  "Not covered".
- Responsive rules for narrow screens are in `styles.css`. Checked in demo mode at
  390, 900 and 1440 px wide (2026-12-25).

## Running

```powershell
uv run prism-api   # terminal 1
uv run prism-ui    # terminal 2, http://127.0.0.1:8501
```

Settings (`PRISM_UI_` prefix): `PRISM_UI_API_URL` (server-to-server) and
`PRISM_UI_PUBLIC_API_URL` (the browser's sign-in link). In production both sit behind one
origin (D-18), so the session cookie reaches both.
