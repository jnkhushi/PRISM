# Connecting PRISM to real GitHub

Updated 2027-01-01. How to register PRISM's GitHub App, what it needs, and how to prove the
connection step by step. GitHub's rules below were checked against docs.github.com on 2026-12-19, 2026-12-24 and 2026-12-30.

## Where things stand

| Part | Built | Proven against real GitHub |
|---|---|---|
| App sign-in token (JWT signed with the App's key) | Yes | **Yes**, 2026-12-31, development App: the key is accepted and a different key is refused |
| Read-only token for one repository, refused if GitHub grants anything else | Yes | **Yes**, 2026-12-31: one repository, read-only, refused once ended, and none given outside the installation. PRISM refusing a token that grants too much is tested only against the simulation |
| User sign-in (OAuth web flow with PKCE, expiring tokens, single-use refresh) | Yes | **Partly**: with `prism-github-check --sign-in` (2026-12-31), including renewing and ending the token, and on PRISM's own page (2027-01-01). That a used refresh or replaced token is refused is unproven |
| Listing installations, repositories and open pull requests | Yes | **Partly**, 2026-12-31: as the App, and installations and repositories for one signed-in person |
| Fetching a pull request's changed files by Git object ID | Yes | **Partly**, 2026-12-31: one small Python file in a private test repository. Renamed, deleted, binary and large files and forks are unproven |
| Webhooks (uninstall, removed repositories, authorization revoked) | Yes | No |
| Automatic reviews (`pull_request` webhook, then the worker asks GitHub) | Yes | No |
| Sessions, access checks, reviews, reports | Yes, stored in Postgres | **Partly**, 2027-01-01: sessions and the list of repositories for one person. Reviews, reports, and refusing a person without access are unproven |

Every "Yes" is covered by tests against a simulated GitHub (`tests/github_fake.py`). The simulation
follows GitHub's documentation. What it cannot prove is that the documentation, the App settings and
PRISM agree in practice.

### Real GitHub validation, 2026-12-31 and 2027-01-01

**The integration as a whole is not verified, because steps 6–12 are not.** Steps 1–5 of the
twelve steps in [GITHUB_VALIDATION.md](GITHUB_VALIDATION.md) have real evidence, from the development
GitHub App and PR #1 of a private test repository:

| Step | Result | Evidence |
|---|---|---|
| 1. App configuration | **REAL VERIFIED** | 7 checks passed, no warning or failure. 03:18:05–03:18:10 UTC |
| 2. App authentication | **REAL VERIFIED** | 2 of 2 tests passed. 03:18:10–03:18:17 UTC |
| 3. Installation token | **REAL VERIFIED** | 2 of 2 tests passed. 03:18:17–03:18:27 UTC |
| 4. Reading the pull request's files | **REAL VERIFIED** | 13 checks passed, no warning or failure, and 1 of 1 test passed. 03:18:27–03:18:57 UTC |
| 5a. Sign-in with `prism-github-check` | **REAL VERIFIED** | 17 checks passed, no warning or failure: sign-in, access to the repository, renewing and ending the token. 06:08:59–06:09:32 UTC |
| 5b. Sign-in on PRISM's own page | **REAL VERIFIED** | Signed in, stayed signed in after a reload, signed out, signed in again. The old session was refused and the stored tokens were deleted. 2027-01-01, 02:47–03:14 UTC |
| 6–12. Webhooks, automatic reviews, queue, stored reviews, retries, renamed, closed and draft pull requests | **Unverified** | Tested only against the simulation |

Steps 1–4 ran against the clean commit `c940fb4`, step 5a against `9e300a1` and step 5b against
`e552df7`, all on `feature/automatic-reviews` with a clean working tree. Only documentation changed
between these commits. Steps 1–5a ran on 2026-12-31. The integration counts as verified only when all twelve steps
have evidence for the same commit. The evidence covers one person and one pull request with one small Python file,
and "read-only" rests on the permissions GitHub reported: no write was attempted. All limits, and how
the tokens were handled, are in section 5 of that guide.

**Earlier run, 2026-12-30.** Steps 1–4 gave the same results against `cc55471` plus uncommitted local
changes, not a clean committed revision. The run of 2026-12-31 replaces it as evidence.

**Earlier checks, 2026-12-27.** By hand and on older code: `prism-github-check` ran once without
`--sign-in`, and no step failed. It signed in as the App, got one correct token and fetched one small
Python file from a private repository. PRISM had also fetched a public Flask pull request without an
App. These are history, not evidence for the twelve steps.

## What each permission is for

PRISM asks for these three and refuses a token that carries anything else.

| Repository permission | Used for |
|---|---|
| Metadata: read | The repository's name, ID and visibility, and receiving `repository` and `public` webhooks. GitHub requires it |
| Pull requests: read | Listing pull requests, their state and their two commits, and receiving `pull_request` webhooks |
| Contents: read | Comparing the two commits and reading the changed files |

PRISM shows its results in its own pages and never writes to GitHub. Posting a review on the pull
request is planned (P9 in the roadmap) and not built. It would need **Pull requests: write**, which
every customer has to accept again, so it is a decision of its own.

## Two Apps, not one

Use a **development App** for testing and a separate **production App** when a server exists. PRISM's
development App is registered; its production App is not. The development App points at this computer
and should be installable only on the owner's account. The production App needs a public HTTPS address and is set up in [RUNBOOK.md](RUNBOOK.md) §1.

## Registering the development App

GitHub → profile picture → **Settings** → **Developer settings** → **GitHub Apps** →
**New GitHub App**.

| Field | Value | Why |
|---|---|---|
| GitHub App name | Anything unique, for example `PRISM Dev <name>` | Shown on the install and sign-in screens |
| Homepage URL | The public repository's URL | Required by the form |
| Callback URL | `http://127.0.0.1:8000/api/auth/github/callback` | Where GitHub returns after sign-in. Must match `PRISM_GITHUB_OAUTH_REDIRECT_URL` exactly. If GitHub offers wildcard matching for callback addresses, leave it off |
| Expire user authorization tokens | **On** | PRISM expects 8-hour tokens with a refresh token. GitHub makes this compulsory for new Apps from 5 January 2027 |
| Request user authorization (OAuth) during installation | Off | PRISM signs people in separately |
| Enable Device Flow | Off | Not used |
| Setup URL, Redirect on update | Empty | Not used |
| Webhook → Active | **Off** | GitHub cannot reach this computer without a tunnel. PRISM notices uninstalls through its hourly check instead. Automatic reviews need the webhook |
| Repository permissions | **Contents: Read-only**, **Metadata: Read-only**, **Pull requests: Read-only** | Select all three by hand: GitHub gives an App no permissions by default. Leave everything else at "No access" |
| Organization and account permissions | No access | Not used |
| Where can this GitHub App be installed? | **Only on this account** | Nobody else can install a development App |

Then **Create GitHub App**, and on the App's page:

1. Note the **Client ID** (it starts with `Iv`; it is not the numeric App ID) and the App's URL name,
   the last part of `github.com/apps/<name>`.
2. **Generate a new client secret.** GitHub shows it once.
3. **Generate a private key.** A `.pem` file downloads. GitHub keeps only the public half, so this
   file is the only copy. Move it to a folder outside the PRISM project.
4. Put the values in the local `.env` file, which is never committed:

   ```
   PRISM_GITHUB_APP_CLIENT_ID=<client ID>
   PRISM_GITHUB_APP_CLIENT_SECRET=<client secret>
   PRISM_GITHUB_APP_PRIVATE_KEY_FILE=<path to the .pem outside the project>
   PRISM_GITHUB_APP_SLUG=<URL name>
   ```

   Never send these values by message, paste them into a document or commit them. If one leaks,
   delete it on the App's page and create a new one.

## Installing it on a test repository

1. Create a **private** repository under your own account with a small Python project. Use your
   own code, not a client's or an employer's.
2. Open a pull request in it that changes a few Python files. A deliberately unsafe line, such as
   `subprocess.call(cmd, shell=True)`, shows whether findings come through.
3. On the App's page choose **Install App** → your account → **Only select repositories** → that
   repository.

PRISM reads the changed files and nothing else. They stay on this computer and are deleted after the
review. No AI provider receives them: model calls are switched off in code.

## Proving the connection

Each stage proves more, and only the last two need a database. The exact order of the first complete
run, with the expected result and the evidence for each test, is in
[GITHUB_VALIDATION.md](GITHUB_VALIDATION.md).

| Stage | Proves | Needs | State |
|---|---|---|---|
| 1. Tests without Docker or Postgres | The GitHub client, sign-in rules, key formats, the screens | Nothing shared | **Available** |
| 2. `prism-github-check` | The real App: its key, permissions, installation, the private repository, the pull request, fetching its files; optionally a real sign-in | The App and `.env` values. No Docker, no database | **Built**, tested against the simulation. Run against real GitHub by hand, not by CI: on 2026-12-27, and on 2026-12-30 and 2026-12-31 without and with `--repo`. No step failed. Run with `--sign-in` once, on 2026-12-31: every check passed |
| 3. Full local run | Sign-in, sessions, access checks, a stored review with real scanners | A Postgres database and Docker for PRISM alone | **Partly done**, 2027-01-01: sign-in and sessions, with a database of its own. The rest waits for permission to use Docker |
| 4. Production | Webhooks, HTTPS, the production App | A server and a domain | Not started |

### Stage 1: tests without shared infrastructure

The full suite needs Postgres and the scanner image. The GitHub client, the sign-in rules and
`prism-github-check` need neither:

```powershell
uv run pytest tests/test_github_check.py tests/test_github_rest.py tests/test_github_app_auth.py
```

### Tests against the real GitHub

`tests/test_real_github.py` runs PRISM's own code against a dedicated test App and test repository.
Nothing in it is simulated, and it only reads. The usual test run and CI leave it out. It reads its
own variables and never `.env`, and a missing one is a failure, not a skip.
On 2026-12-31 five of its seven tests ran and passed on a clean commit (steps 2–4 above). **The other two, the review of
a real pull request and the acceptance of a real webhook delivery, have not been run.**

| Variable | Value |
|---|---|
| `PRISM_REAL_GITHUB_CLIENT_ID` | Client ID of the test App |
| `PRISM_REAL_GITHUB_PRIVATE_KEY_FILE` | Path of its private key, outside the project |
| `PRISM_REAL_GITHUB_REPOSITORY` | `owner/name` of the test repository, on which the App is installed |
| `PRISM_REAL_GITHUB_PULL` | Number of a pull request there that changes a Python file |

```powershell
uv run pytest -m real_github tests/test_real_github.py
```

Two tests need more: `-k deterministic_review` needs Docker and the scanner image, and
`-k real_webhook` needs a running PRISM that GitHub can reach and a push in the last three days.
To leave both out, add `-k "not deterministic_review and not real_webhook"`.

### Stage 2: `prism-github-check`

A command that talks only to GitHub, with the same code a real review uses. It needs no database and
no Docker.

**Install.** From the project folder, `uv sync` adds the command. It needs nothing else.

**Configure.** Register the App, install it on a test repository and fill in the four `.env` values
as described above. Run the command from the project folder, because `.env` is read from there.

**Run.** Start with the App alone:

```powershell
uv run prism-github-check
```

Then read the newest open pull request of the test repository:

```powershell
uv run prism-github-check --repo owner/name
```

Then sign in as a person as well. Stop `prism-api` first, because both use the callback port:

```powershell
uv run prism-github-check --repo owner/name --sign-in
```

| Option | Effect |
|---|---|
| `--repo OWNER/NAME` | Also reads this repository. Type the name exactly as GitHub shows it |
| `--pull NUMBER` | Reads this pull request, open or closed, instead of the open one updated last |
| `--sign-in` | Also signs a person in, in the browser. Needs the client secret |

**What it checks**

| Part | Steps |
|---|---|
| GitHub App | Settings and key file; GitHub accepts the key; permissions are exactly the three read-only ones; webhook events; the webhook's settings, and how many deliveries of the last three days were accepted; every installation, with its permissions and whether it covers all repositories |
| Repository | The App can reach it; a token limited to this repository reaches exactly this repository; open pull requests; the changed files are fetched, checked against their Git IDs and compared with GitHub's own list |
| Sign-in as a person | The browser sign-in with PKCE; who signed in; whether they can reach the repository; tokens end and can be renewed; the token is ended afterwards |

**Reading the result.** Each line starts with `PASS`, `WARN`, `FAIL` or `SKIP`, with advice below it
when there is something to do. The last lines count them and name what was not checked. The exit code
is 0 when nothing failed, 1 when something did, 2 for wrong arguments and 130 when interrupted. A
warning does not change the exit code, so read them.

| Message | Usual cause |
|---|---|
| The client ID and key do not belong to the same App | A value from another App, a deleted key, or a wrong clock |
| A permission is missing or not needed | The App's page. After a change, the account's owner must accept it in the installation's settings |
| The App cannot reach the repository | A spelling mistake, or the repository is not selected in the installation |
| The webhook's content type is not JSON | GitHub can also send form data, which PRISM refuses |
| Deliveries were not accepted | 401: the secrets differ. 404: the server has none. 0 or 502: GitHub could not reach the server |
| The callback port is in use | `prism-api` is running |
| Nobody finished the sign-in in time | The App's callback URL differs from `PRISM_GITHUB_OAUTH_REDIRECT_URL` |

**What it does to protect you**

- It cannot change a repository or a pull request. Its HTTP client refuses every request except
  reads, token requests and ending the sign-in token it created.
- It prints no tokens, keys, secrets, code, file names or pull request titles. It does print the
  names of the App, of the accounts that installed it, of the chosen repository and of the person who
  signs in. Look at the output before sharing it.
- Changed files go to a new temporary folder and are deleted before the command ends, also after an
  error or Ctrl+C. If deleting fails, that is a failure and the folder is named.
- Sign-in tokens stay in memory. Only the token of this check is ended, so other sign-ins continue.

**Limits**

- Deleting is ordinary deletion. It does not overwrite the disk, and it cannot happen if the
  process is killed or the computer loses power. Folders named `prism-github-check-…` left in the
  temporary folder can be deleted by hand.
- The App's tokens for the repository are not ended early. They are read-only, are never stored and
  end after one hour.
- A public repository does not prove access to private code. The command warns about it.
- Sign-in works only with a callback address on this computer, so not with the production App.
- One repository and one pull request are read per run.
- It does not cover the database, the separation of customers, the worker, the scanners, how PRISM
  handles a webhook, or PRISM's screens. Stages 3 and 4 do.

## Live checklist for the hosted service

For the production App, on a server set up with [RUNBOOK.md](RUNBOOK.md). **None of these has been
done.** Use a private test repository of your own, never a customer's.

- [ ] Sign in, sign out, and sign in again; a second person without access sees nothing of yours
- [ ] Install the App on one repository; the workspace appears and GitHub lists read access only
- [ ] Add and remove a repository; PRISM follows within minutes
- [ ] GitHub's *Recent Deliveries* shows 204 for each event, and pressing *Redeliver* changes nothing
- [ ] Start a review; its commit, files and lines match GitHub, and all three scanners succeed
- [ ] Review a pull request from a fork, one with a renamed file, and one that is too large
- [ ] Switch automatic reviews on, push twice within a minute: one review, of the last commit
- [ ] Close a pull request, and turn another into a draft, while its automatic review still waits:
      the review is cancelled and given back
- [ ] Rename the repository, then push: the review still runs
- [ ] `prism-github-check` with the production App's settings: the webhook and its deliveries pass
- [ ] Stop the API, push, start it again: the missed event is reviewed within the hour
- [ ] Remove a person's access to the repository: they lose its reviews within 10 minutes
- [ ] Suspend, resume and uninstall the App: reviews stop, start and stop again
- [ ] Stay signed in for more than 8 hours, so that GitHub's sign-in token has to be renewed
- [ ] Search the logs and the database for tokens and source code: there must be none

## Open questions only a real App can answer

- Whether GitHub's real answers match the simulation in every field PRISM reads. Stage 2
  shows differences one step at a time. They did match for one small pull request. Renamed, deleted,
  binary and large files are unproven. Sign-in (steps 5a and 5b) met no difference either.
- Rate limits during repository listing for accounts with many repositories.
