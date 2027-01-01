# Validating PRISM against real GitHub

Updated 2027-01-01. The settings a real run needs, and twelve tests in order. How to register the
App and what each permission is for is in [GITHUB_APP_SETUP.md](GITHUB_APP_SETUP.md).

**Steps 1–5 are verified against real GitHub: steps 1–4 on the clean commit `c940fb4` and step 5a, the
sign-in check, on `9e300a1` (both 2026-12-31), and step 5b, sign-in on PRISM's own page, on `e552df7`
(2027-01-01). Steps 6–12 are not, so the GitHub integration as a whole is not verified.** A step counts only when its evidence exists. A green CI run is not evidence here: CI uses a simulated GitHub. Section 5
has the results and their limits.

## 1. Settings

A setting that is missing, or blank, counts as not set.

| Setting | Where the value comes from | Needed for steps | How to check it without showing it |
|---|---|---|---|
| `PRISM_GITHUB_APP_CLIENT_ID` | The App's page → About → Client ID. Not the numeric App ID | 1–12 | `prism-github-check`: *App sign-in* passes |
| `PRISM_GITHUB_APP_PRIVATE_KEY_FILE` | Path of the `.pem` that GitHub downloaded, outside the project | 1–5a, 6–12 | The same line: GitHub accepts the key |
| `PRISM_GITHUB_APP_SLUG` | The last part of `github.com/apps/<name>` | 1, 5 | No warning that it does not match |
| `PRISM_GITHUB_APP_CLIENT_SECRET` | The App's page → Client secrets. Shown once, when it is made | 5–12 | `prism-github-check --sign-in` passes |
| `PRISM_GITHUB_WEBHOOK_SECRET` | You make it (below), and paste the same value in the App's webhook settings | 6–12 | *Webhook deliveries* are accepted. HTTP 401 means that the two differ |
| `PRISM_REAL_GITHUB_CLIENT_ID` | As the client ID above, of the App under test | Tests in `tests/test_real_github.py` | The tests start |
| `PRISM_REAL_GITHUB_PRIVATE_KEY_FILE` | As the key path above | The same | The same |
| `PRISM_REAL_GITHUB_REPOSITORY` | `owner/name` of your test repository | The same | The same |
| `PRISM_REAL_GITHUB_PULL` | Number of a pull request there that changes a Python file | The same | The same |

The `PRISM_GITHUB_*` settings go in a git-ignored `.env`, or in `deploy/production.env` on a server.
The four `PRISM_REAL_GITHUB_*` ones are read from the terminal only, never from `.env`. They hold
no secret; the key itself stays in its file:

```powershell
$env:PRISM_REAL_GITHUB_CLIENT_ID = "<client ID>"
$env:PRISM_REAL_GITHUB_PRIVATE_KEY_FILE = "<path of the .pem>"
$env:PRISM_REAL_GITHUB_REPOSITORY = "<owner/name>"
$env:PRISM_REAL_GITHUB_PULL = "<number>"
```

This makes a webhook secret and puts it on the clipboard without showing it. Paste it in both
places, then copy something else. Production refuses one shorter than 32 characters.

```powershell
uv run python -c "import secrets; print(secrets.token_hex(32), end='')" | Set-Clipboard
```

## 2. The App's settings at GitHub

| Setting | Development App, steps 1–5 | Development App, steps 6–12 | Production App |
|---|---|---|---|
| Repository permissions | Contents, Metadata, Pull requests: read-only | The same | The same |
| Subscribed events | None | Pull request, Repository, Public | Pull request, Repository, Public |
| Webhook | Off | On | On |
| Webhook URL | – | `https://<temporary address>/api/webhooks/github` | `https://<domain>/api/webhooks/github` |
| Content type | – | `application/json` | `application/json` |
| SSL verification | – | On | On |
| Callback URL | `http://127.0.0.1:8000/api/auth/github/callback` | The same | `https://<domain>/api/auth/github/callback` |
| Wildcard matching for the callback | Off | Off | Off |
| Expire user authorization tokens | On | On | On |
| Who can install it | Only this account | Only this account | Only your account until the live checklist is done |

GitHub sends installation and authorization events without a subscription. `PRISM_SESSION_COOKIE_SECURE`
is `false` only while the sign-in address is plain `http`, so never in production.

## 3. What the steps need

| Steps | Needs |
|---|---|
| 1–4 | The first three settings and the installed development App. No database, no Docker |
| 5a | Also the client secret and a browser |
| 5b | Also a Postgres database for this validation alone, `prism-api` and `prism-ui`. No worker, Docker, public address or App key |
| 6–12 | A Postgres database for this validation alone, Docker for the scanners, and an address at which GitHub reaches PRISM |

**A database of its own.** `prism-api`, `prism-worker`, `alembic` and `prism-admin` use the database
named in the `.env` of the folder they are started in. Do not start them in the project folder if
that file names a database that anything else uses. Make a separate folder outside the project, with
its own `.env` for the whole validation: a database with its own name, port, data folder and login,
new `PRISM_SESSION_SECRET` and `PRISM_TOKEN_ENCRYPTION_KEY` values, and the GitHub settings above.
Start every command there. This shows which database it will use, without the password:

```powershell
uv run --project <PRISM folder> python -c "from sqlalchemy import make_url; from prism.core.config import get_settings; u = make_url(get_settings().database_url.get_secret_value()); print(u.host, u.port, u.database, u.username)"
```

Stop if that is not the new database. Never run the whole test suite with `PRISM_TEST_DATABASE_URL`
naming a database you want to keep: the tests empty it.

**The scanners.** Every GitHub review needs Docker and the `prism-scanners` image. The recorded
scanner mode replays the built-in sample only.

**An address for webhooks.** GitHub cannot reach a computer at home. Either use a server (see
[RUNBOOK.md](RUNBOOK.md)) or a temporary tunnel. A tunnel makes PRISM's whole API public while it
runs, and its operator can read the traffic. Use it with your own test repository only, close it
after the session, and switch the App's webhook off again. Do not use a relay that lets anyone read
the payloads, or that rebuilds the message: the signature covers the exact bytes.

**Starting PRISM**, from the validation folder, once the database is confirmed:

```powershell
uv run --project <PRISM folder> alembic -c <PRISM folder>\alembic.ini upgrade head
```

Then `prism-api` and `prism-worker` the same way, each in its own terminal, and `prism-ui` from the
project folder. `/api/health/ready`, `/api/health/worker` and `/api/health/github` must return 200,
the last one with `healthy`. Activate your workspace after signing in: `prism-admin activate <login>`.

## 4. The twelve tests

Use a private test repository of your own. For every step note the date, the commit PRISM ran at,
and the evidence. Keep tokens, keys, addresses with a `code` in them and source code out of it.

### Without a database

**1. App configuration**
- Before: the first three settings, and the App installed on the test repository only.
- Run: `uv run prism-github-check`
- Expected: *Settings*, *App permissions*, *Webhook events* and *Installations* pass, and the exit code is 0.
- Failure: any `FAIL`, or a permission that is missing, extra or not read-only.
- Evidence: the complete output.

**2. App authentication**
- Before: step 1.
- Run: `uv run pytest -m real_github tests/test_real_github.py -k "accepts_the_key or someone_else"`
- Expected: 2 passed. GitHub accepts the App's key and refuses another one.
- Failure: anything else, also an error about a missing variable.
- Evidence: the test summary.

**3. Installation token**
- Before: step 2.
- Run: the same file with `-k "reaches_one_repository or outside_the_installation"`
- Expected: 2 passed. The token is read-only, reaches one repository, ends within the hour, and is dead once ended. No token is given for a repository outside the installation.
- Failure: a token that reaches more, that lives on, or that is given for another repository.
- Evidence: the test summary.

**4. Reading the test repository**
- Before: step 3, and an open pull request that changes a Python file.
- Run: `uv run prism-github-check --repo <owner/name> --pull <number>`, then the test file with `-k changed_files`
- Expected: *Changed files* passes with the same files as GitHub's own list, the clean-up passes, and the test passes.
- Failure: a missing or extra file, a Git ID that does not match, or a folder left behind.
- Evidence: the output, and the pull request's *Files changed* count.

**5. Sign-in as a person**
- Before: the client secret. For 5b also a running PRISM.
- Run (a): stop `prism-api`, then `uv run prism-github-check --repo <owner/name> --sign-in`
- Run (b): sign in on PRISM's own page, sign out, sign in again.
- Expected: (a) *Sign-in*, *Person's access*, *Token renewal* and *Sign-out* pass. (b) your account and the test repository appear; after signing out, `/api/me` answers 401.
- Failure: an error about the redirect address, a token without an end, or a repository you cannot read.
- Evidence: the output of (a); for (b) the `login` entries in `audit_log`. (a) alone does not prove (b).

### With a running PRISM

**6. Webhook signature**
- Before: the webhook settings of section 2, and PRISM running at that address.
- Do: send a delivery with the right secret. Then start `prism-api` with a different `PRISM_GITHUB_WEBHOOK_SECRET`, press *Redeliver*, restore the right one, and press *Redeliver* again.
- Expected: 204, then 401, then 204 under the App's *Advanced → Recent Deliveries*. The refused one adds no row to `webhook_deliveries`.
- Failure: any other status, or any effect of the refused delivery.
- Evidence: the three statuses with their times, and `prism-github-check` counting accepted deliveries.

**7. Duplicates and replays**
- Before: step 6, and a `pull_request` delivery that has been handled.
- Do: press *Redeliver* on it. GitHub sends it with the same delivery ID.
- Expected: 204, still one row with that ID in `webhook_deliveries`, and no further review or charge.
- Failure: a second review, or a second row in `usage_records`.
- Evidence: the counts before and after.
- Simulated only: an old message sent under a new delivery ID. GitHub does not send such messages, so `test_a_replay_under_a_new_delivery_id_reviews_and_charges_nothing_twice` covers it.

**8. Automatic review is triggered**
- Before: automatic reviews switched on for the test repository, by an owner or admin in PRISM.
- Do: push two commits to the pull request within a minute, and wait three minutes.
- Expected: one row in `pull_updates` with the outcome `queued`, and one automatic review, of the last commit.
- Failure: no review, two reviews, or the first commit.
- Evidence: the delivery in *Recent Deliveries*, the review's commit in PRISM, and the same commit on GitHub.

**9. Queue**
- Before: step 8.
- Expected: the review goes from queued to running to completed, `/api/health/worker` stays `ok`, and the job ends as `DONE`.
- Failure: a review that stays queued, fails, or runs twice.
- Evidence: the review's progress in PRISM, and `attempts` = 1 in `jobs`.

**10. Stored review**
- Before: step 9. Best with a deliberately unsafe line in the pull request, such as `subprocess.call(cmd, shell=True)`.
- Do: compare the review with GitHub, restart PRISM and open it again. Also run the test file with `-k deterministic_review`.
- Expected: the same commit, files and lines as GitHub; all three scanners succeeded; the unsafe line is found; the review is not marked partial, and is unchanged after the restart.
- Failure: a wrong commit or line, a failed scanner, or a finding without evidence.
- Evidence: the exported report, and the pull request's link.

**11. Retry after an outage**
- Before: step 10. A real outage of GitHub cannot be arranged, so its two halves are induced here. Record them as induced.
- Do (a): stop the worker and start it with `$env:PRISM_GITHUB_API_URL = "https://127.0.0.1:9"`. Push, wait five minutes, then restart it without that variable.
- Do (b): leave the tunnel or proxy running and stop `prism-api`. Push, start it again, and wait up to an hour.
- Expected: (a) `pull_updates` says `unreachable` while it waits, and the review then completes by itself, within 15 minutes. (b) GitHub shows a failed delivery and later an accepted one with the same ID, and the commit is reviewed once.
- Failure: a review that is lost, failed or done twice.
- Evidence: the outcome before and after, the two deliveries, and one row in `usage_records` for each commit.

**12. Renamed, closed and draft**
- Before: step 10.
- Do (a): rename the repository at GitHub and push before anyone opens PRISM.
- Do (b): push, and close the pull request within two minutes. After three minutes reopen it.
- Do (c): push, and convert it to a draft within two minutes. After three minutes mark it ready.
- Expected: (a) the review completes, and PRISM shows the new name at the next visit. (b) no review and the outcome `closed`, then one review after reopening. (c) the same with `draft`.
- Failure: a failed review in (a), or a review of a closed or draft pull request.
- Evidence: the outcomes in `pull_updates`, and the reviews with their commits.
- Simulated only: cancelling a review that is already queued. With one customer the worker begins it at once, so there is no moment to close the pull request in. `test_a_waiting_review_ends_with_its_pull_request_and_can_come_back` covers it.

**Afterwards:** search PRISM's logs and the database for `ghs_`, `ghu_`, `ghr_`, `BEGIN` and a line of
the test code. The log must have none, and the database none outside a finding's own short excerpt.
Then close the tunnel, switch the webhook off, and delete the validation folder and database.

## 5. Record

*Simulated* is what the automated tests prove. *Real* says no until the evidence exists.

| Step | Simulated | Real |
|---|---|---|
| 1. Configuration | Yes | **REAL VERIFIED** on `c940fb4`, 2026-12-31: 7 checks passed, no warning or failure |
| 2. Authentication | Yes | **REAL VERIFIED** on `c940fb4`, 2026-12-31: 2 of 2 tests passed |
| 3. Installation token | Yes | **REAL VERIFIED** on `c940fb4`, 2026-12-31: 2 of 2 tests passed |
| 4. Reading the repository | Yes | **REAL VERIFIED** on `c940fb4`, 2026-12-31: 13 checks passed, no warning or failure, and 1 of 1 test passed |
| 5a. Sign-in check | Yes | **REAL VERIFIED** on `9e300a1`, 2026-12-31: 17 checks passed, no warning or failure |
| 5b. Sign-in on PRISM's own page | Yes | **REAL VERIFIED** on `e552df7`, 2027-01-01: signed in, stayed signed in after a reload, signed out, signed in again |
| 6. Signature | Yes, with GitHub's published example | No |
| 7. Duplicates | Yes | No |
| 8. Automatic review | Yes | No |
| 9. Queue | Yes, on real PostgreSQL in CI | No |
| 10. Stored review | Yes, on real PostgreSQL in CI | No |
| 11. Retry | Yes | No |
| 12. Renamed, closed, draft | Yes | No |

The integration is verified when all twelve have real evidence for the same commit. It is **not
verified yet**: steps 6–12 have none. Steps 1–4 ran on `c940fb4`, step 5a on `9e300a1` and step 5b on
`e552df7`. Between those commits only this document, [GITHUB_APP_SETUP.md](GITHUB_APP_SETUP.md) and
[CURRENT_STATUS.md](CURRENT_STATUS.md) changed, so the code was the same.

### Latest run, 2027-01-01: step 5b, sign-in on PRISM's own page

| | |
|---|---|
| Time | 02:47–03:14 UTC |
| Code | Commit `e552df7` on `feature/automatic-reviews`, with a clean working tree |
| App and repository | the development GitHub App and a private test repository |
| Database | Portable PostgreSQL 16.16, not installed as a service and used for this validation alone, with its own port, data folder and login. All migrations ran on an empty database |
| Running | `prism-api` on port 8765 and `prism-ui` on port 8501, on `127.0.0.1` only. No worker, scanner or Docker. The App's private key was not given to PRISM |

| Part | Time (UTC) | What was shown |
|---|---|---|
| 1. Sign in | 02:47 | PRISM showed the expected GitHub account and the private test repository. One user and one session were stored, the session as a hash. The stored tokens were encrypted; PRISM could decrypt them and GitHub accepted the access token |
| 1. Reload | 03:05 | After a reload of the page `/api/me` answered 200, without a new sign-in, user or session |
| 2. Sign out | 03:09–03:12 | *Sign out everywhere else* ended the other session. *Sign out* ended the last one and deleted the stored GitHub tokens. `/api/me` answered 200 before and 401 after, also when the page was reloaded with the old cookie |
| 3. Sign in again | 03:13 | The same user record, one new session and one new token record. The ended session stayed refused |

After part 3 there was still one user, workspace, membership, installation and repository, and they
matched GitHub's own answers. `audit_log` held every sign-in, the ended session and the sign-out. No
token, secret or sign-in code was in the logs, and none was readable in the database.

**Limits of this evidence**

- A second sign-in at 03:01, before the sign-out, was not planned. It reused the user and the token
  record and added a second session: signing in again does not end the earlier session of the same
  browser. That one ends after 12 hours without use.
- Signing out deletes PRISM's copy of the GitHub tokens. It does not end them at GitHub, where an
  access token lasts up to 8 hours.
- Whether GitHub showed its authorization page at the first sign-in was not recorded. At the last one
  it answered within two seconds, so it most likely skipped the page.
- Tested only against the simulation: a refused authorization, a wrong, reused or expired `state`, and
  the end of a session after 12 hours without use or 7 days.
- Not shown: that GitHub refuses a wrong PKCE verifier. PRISM used the login that owns the tables, so
  row-level security was not exercised.
- One person and one repository, over plain `http` on one computer.

### Run of 2026-12-31: step 5a, sign-in check

| | |
|---|---|
| Command | `prism-github-check` with `--repo` and `--sign-in`, run once |
| Time | 06:08:59–06:09:32 UTC |
| Code | Commit `9e300a1` on `feature/automatic-reviews`. The working tree was completely clean before and after the run |
| App and repository | the development GitHub App and a private test repository |
| Callback | Plain `http` on `127.0.0.1`, port 8765, for this run only. It is registered in the App beside the usual port 8000 address |
| Result | 17 passed, 0 warnings, 0 failed, 0 skipped |

| Check | Result | What was shown |
|---|---|---|
| App and repository | Passed | The 13 checks of steps 1 and 4, again without a warning or failure |
| Sign-in | Passed | A person signed in, in the browser, with the expected GitHub account |
| Person's access | Passed | That person reaches the private test repository through the App |
| Token renewal | Passed | A renewed token works for the same person |
| Sign-out | Passed | GitHub confirmed the end of the renewed token |

**Limits of this evidence**

- Step 5a only. This run did not cover PRISM's own sign-in page, its sessions and its database. Step 5b
  did, later.
- The person signing in checked by eye that GitHub's page named the right App. The command cannot see
  that page.
- The first token was replaced by the renewal. That GitHub refuses it afterwards was not tested.
- The run used port 8765, not PRISM's usual port 8000.
- One person, who can read the repository. A person without access was not tried.

**Tokens.** The sign-in tokens were held in memory only. The two read-only repository tokens of this
run were not ended early and expire by about 07:09 UTC on 2026-12-31. The person's authorization of
the App stays at GitHub until they remove it.

### Run of 2026-12-31: steps 1–4 on a clean commit

| | |
|---|---|
| App | the development GitHub App |
| Test repository | a private test repository, PR #1 |
| Code | All steps 1–4: commit `c940fb4` on `feature/automatic-reviews`. The working tree was completely clean before and after the run |
| Where | On the maintainer's computer, not in CI, without a database or Docker |

| Step | Time (UTC) | What was shown |
|---|---|---|
| 1 | 03:18:05–03:18:10 | GitHub accepts the App's key. The App has Contents, Metadata and Pull requests, all read-only, and nothing else. It has one installation, limited to selected repositories. No webhook and no events are set, as intended for steps 1–5 |
| 2 | 03:18:10–03:18:17 | GitHub accepts the App's key and refuses a different key, which PRISM reports as refused credentials |
| 3 | 03:18:17–03:18:27 | A token reached the test repository only, carried the three read-only permissions, was valid for at most an hour, and was refused once PRISM had ended it. GitHub gave no token for a repository outside the installation |
| 4 | 03:18:27–03:18:44 (check) and 03:18:44–03:18:57 (test) | The one changed file (Python, 128 bytes) was fetched, matched its Git ID and GitHub's own list, and was deleted from the temporary folder |

The repository's timestamps and the pull request's state, commit, comments and reviews were the same
before and after the run.

**Limits of this evidence**

- One pull request with one small Python file. Renamed, deleted, binary and large files, large pull
  requests and forks are unproven on real GitHub.
- The repository outside the installation was somebody else's public one, not a second private one
  of the same account.
- That the token is read-only rests on the permissions GitHub reported. No write was attempted.
- Webhook settings and deliveries could not be checked, because the App has none.
- Not covered: sign-in, webhooks, automatic reviews, the queue, scanners and findings, stored
  reviews, retries, the database and the separation of customers. That is steps 5–12.

**Tokens.** `prism-github-check` does not end its two repository tokens early. Both are read-only,
were held in memory only and expire by about 04:19 UTC on 2026-12-31. The test file ended its own.

### Earlier run, 2026-12-30: steps 1–4

The same steps gave the same results, with the same App, repository and pull request, between
05:00:51 and 05:05:03 UTC: 7 checks; 2 of 2 tests; 2 of 2 tests; 13 checks and 1 of 1 test. That run
used `cc55471` plus uncommitted local changes, not a clean committed revision. The run of 2026-12-31
replaces it as evidence.
