# Runbook: running PRISM for a customer

Updated 2026-12-29. For the person operating PRISM on one Linux server.

**What has been rehearsed:** the whole stack in this guide, on the maintainer's Windows machine
with Docker Desktop, throwaway keys and a self-signed certificate. That included a sample review,
signed and forged webhooks, the limited database logins, a backup, and a restore onto an empty
Postgres server. **What has not:** a real server, a public certificate, a real GitHub App,
rootless Docker, moving to a new machine, or the base images as pinned since
2026-12-29. Rehearse those before a customer connects.

Every `docker compose` command below means:

```bash
docker compose --env-file deploy/production.env -f deploy/docker-compose.yml <command>
```

## 1. First set-up

Needs accounts that do not exist yet: a server, a domain name and a GitHub App.

1. **Server.** A current Debian or Ubuntu LTS with 2 CPUs and 4 GB memory. Choose an encrypted
   disk if the provider offers one. Allow incoming ports 22, 80 and 443 only. Use SSH keys, turn
   off password sign-in and turn on automatic security updates.
2. **Docker.** Install Docker Engine from Docker's own package repository.
3. **Domain.** Point the name at the server. Caddy gets the HTTPS certificate by itself.
4. **GitHub App.** Create a separate one for production; the development App and the reasons for
   each setting are in [GITHUB_APP_SETUP.md](GITHUB_APP_SETUP.md). Settings:

   | Setting | Value |
   |---|---|
   | Callback URL | `https://<domain>/api/auth/github/callback` |
   | Expire user authorization tokens | On |
   | Webhook | On. URL `https://<domain>/api/webhooks/github`, content type `application/json`, SSL verification on, and a secret that you also set as `PRISM_GITHUB_WEBHOOK_SECRET` |
   | Webhook events | Repository, Public, Pull request. GitHub always sends installation and authorization events |
   | Repository permissions | Contents: read. Pull requests: read. Metadata: read. Nothing else. |
   | Where it can be installed | Only your account for testing; any account for a customer |

   Webhooks are optional. Without them PRISM notices an uninstall within the hour instead of at
   once, and there are no automatic reviews. A webhook can take access away and can ask for a
   review where an owner or admin switched automatic reviews on. It never gives access. Pull
   request events that failed while PRISM was down are asked for again within the hour, up to
   three days back. After more than 50 of them it takes several hours.

   Create a client secret and a private key. Never send either by message or commit them.
5. **Folders and key.** User 10002 is the account PRISM runs as inside its containers.

   ```bash
   sudo install -d -m 700 -o 10002 -g 10002 /var/lib/prism/workspaces
   sudo install -d -m 700 /var/lib/prism/backups
   sudo install -d -m 755 /etc/prism
   sudo install -m 400 -o 10002 -g 10002 downloaded-key.pem /etc/prism/github-app.pem
   shred -u downloaded-key.pem
   ```
6. **Settings.** Copy `deploy/production.env.example` to `deploy/production.env`, fill it in and
   run `chmod 600 deploy/production.env`. PRISM refuses to start with unsafe settings, such as
   plain http, or keys and payment webhook secrets that it could not use.
7. **Base images.** They are pinned by digest in `deploy/Dockerfile` and
   `deploy/docker-compose.yml`, so they never change by themselves, **not even for security fixes**.
   Renew them monthly and after any serious notice: `docker pull <image>:<tag>`, then
   `docker image inspect --format '{{index .RepoDigests 0}}' <image>:<tag>`, replace the digest,
   and update as in §3.
8. **Build and start.**

   ```bash
   docker build -t prism-scanners:0.3.0 scanners-image
   docker compose --env-file deploy/production.env -f deploy/docker-compose.yml up -d --build
   ```
9. **Check.** These must return 200: `/api/health`, `/api/health/ready`, `/api/health/worker`,
   `/api/health/github`. The last one must also say `healthy`, a few seconds after the worker started.
   `/api/docs` must return 404. Sign in, install the App on a test repository, activate yourself
   (§2) and review one pull request.

### Rootless Docker

The worker controls Docker, and whoever controls Docker controls the server. A break-in to the
worker would therefore be a break-in to everything. Running scans in a second, rootless Docker
limits the damage to one unprivileged account.

Set it up for a dedicated account with Docker's rootless guide. Then:

- build the scanner image in **that** Docker;
- set `PRISM_DOCKER_SOCKET` to its socket and `PRISM_DOCKER_GID` to that account's group;
- let that account pass through the workspace folder: `setfacl -m u:<account>:x /var/lib/prism/workspaces`;
- run a sample review, and confirm that all three scanners succeed and findings appear.

**Not tested yet.** Treat a review with zero findings on the sample pull request as a failure.

## 2. Customers

```bash
docker compose … run --rm migrate prism-admin workspaces                 # list
docker compose … run --rm migrate prism-admin activate acme --daily-limit 20 --retention-days 90
docker compose … run --rm migrate prism-admin set-plan acme team --until 2027-03-31
docker compose … run --rm migrate prism-admin set-role acme alice OWNER   # an organisation's first owner, or when the owner is gone
docker compose … run --rm migrate prism-admin suspend acme               # stop new reviews
docker compose … run --rm migrate prism-admin metrics --days 30 --workspace acme
docker compose … run --rm migrate prism-admin delete-workspace acme --yes # permanent
```

Operator commands run in the `migrate` service because only it signs in to the database as the
owner. Plans and payments: [BILLING.md](BILLING.md).

A workspace appears when the App is installed and someone who can reach that installation signs in or
refreshes. Its members can browse, but cannot start reviews, including the sample, until you
activate it.

An organisation's workspace has no owner until you name one with `set-role`. Check first that the
person speaks for the organisation: PRISM cannot. They must have signed in and be an active member.

**Offboarding:** offer the export (Settings → Prepare export), ask the customer to uninstall the
App, run `delete-workspace`, then confirm in writing. Say that backups keep the deleted data
until they expire, 7 days by default.

## 3. Updating and rolling back

```bash
docker compose … exec backup /bin/bash /backup.sh --once
git pull --ff-only
PRISM_VERSION=<new tag> docker compose … up -d --build
```

Use a new `PRISM_VERSION` each time, so the previous image stays available. The worker finishes
its current review before it stops. To roll back, start the previous version again. If the update
changed the database, restore the backup too (§4). An older version does not start on a newer
database by itself, and undoing a migration on real data has never been tried.

After changing any scanner version, run `tests/test_scanner_suppression.py`.

## 4. Backups

The `backup` service writes one checked file a day and keeps 7 days. If a backup fails, it deletes
nothing, logs `BACKUP FAILED` and tries again an hour later. **The files sit on the same server.**
Copy them elsewhere, encrypted, before a customer relies on PRISM. Fetch them from another machine
that you control, so that a break-in on the server cannot delete the copies. For example daily, with
[age](https://age-encryption.org) and a public key whose private half is not on that machine:

```bash
ssh <server> "sudo sh -c 'cat \$(ls /var/lib/prism/backups/prism-*.dump | tail -1)'" |
  age -r <public key> > "prism-$(date -u +%F).dump.age"
```

**Not tried on a real server.** Afterwards decrypt one copy and restore it, and delete copies as old
as the retention you promise customers (7 days).

Keep `production.env` and the App key in a password manager: without
`PRISM_TOKEN_ENCRYPTION_KEY`, users must sign in again after a restore.

Restore into a new database and look at the counts:

```bash
docker compose … exec backup ls /backups
docker compose … exec backup /bin/bash /restore.sh <file> prism_restore
```

To switch over, stop everything that writes, then swap the names:

```bash
docker compose … stop api worker ui backup
docker compose … exec postgres psql -U prism -d postgres \
  -c 'ALTER DATABASE prism RENAME TO prism_before_restore' \
  -c 'ALTER DATABASE prism_restore RENAME TO prism'
docker compose … up -d
```

Delete `prism_before_restore` only when you are sure. A restore brings back data that was deleted
after the backup, so repeat those deletions.

## 5. Changing keys

| Key | Steps | Effect |
|---|---|---|
| GitHub App private key | Create a second key in GitHub, replace the file, `up -d --force-recreate worker`, check that `/api/health/github` says `healthy`, delete the old key in GitHub | None |
| GitHub client secret | Create a new one, update `production.env`, `up -d`, delete the old one | None |
| Token encryption key | Move the old key to `PRISM_TOKEN_ENCRYPTION_KEY_PREVIOUS`, set a new key, raise `…_VERSION` by 1, `up -d`, run `prism-admin rotate-tokens`, then clear `…_PREVIOUS` | None |
| Session secret | Replace it and `up -d` | Open pages must be reloaded |
| API or worker database password | Change it in `production.env`, then `up -d`. The `migrate` service sets it | Short outage |
| Postgres owner password | Change it in Postgres, then in `production.env`, then `up -d` | Short outage |
| GitHub webhook secret | Change it in GitHub and in `production.env`, then `up -d` | Webhooks fail in between; the hourly check catches up |

## 6. Watching

Use any outside uptime service on these four addresses, every few minutes:

| Address | A failure means |
|---|---|
| `/api/health` | The server, Caddy or the API is down |
| `/api/health/ready` | The database is down |
| `/api/health/worker` | `no-worker`: nothing is running reviews. `queue-stuck`: one has waited over 30 minutes. `scanners-failing`: no scanner worked in the latest review that reached scanning |
| `/api/health/github` | `degraded`: the worker cannot sign in to GitHub as the App, so reviews wait. `problem` says whether the credentials are `missing`, `unreadable`, `invalid` or `refused`, and `message` what to check |

`/api/health/github` answers 200 with `unknown` when no worker has confirmed the key for two hours, for
example while GitHub is away. The address itself never asks GitHub. The worker does: when it starts,
once an hour while the key works, and every five minutes while it does not, unless a review has just
shown it. The warning goes away by itself after the first sign-in that works.

`prism-admin check` gives the same and more in one list, and exits with 1 if anything needs you.

Every API answer has an `X-Request-ID`. An error page shows it to the customer; search the logs for
it to find the cause.

Check weekly: disk space (`df -h`), that yesterday's backup exists, and failed reviews in
`prism-admin metrics`. No alert is set up until you choose and configure a service.

There is no separate error-tracking service: it would receive customers' data. Errors are in the
logs under their request ID.

Before the first customer, cause each alarm once on purpose: stop the worker, stop Postgres, and take
the server offline. An alarm nobody has seen working does not count.

Logs: `docker compose … logs --since 1h api worker`. They are JSON, and known tokens and keys are
removed. Database errors are shortened so that they do not repeat stored values. Logs should contain
no customer code; report it as a defect if they do. Postgres keeps its own log
(`docker compose … logs postgres`). It is set not to quote rejected rows, but a message can still
quote a single bad value: do not share it.

## 7. Problems

| Symptom | First step |
|---|---|
| Reviews stay QUEUED | Look at the worker's logs; check `PRISM_DOCKER_GID` |
| "worker not started" in its log | The App's private key is missing, unreadable or not a key. Check `PRISM_GITHUB_APP_KEY_PATH`, owner uid 10002 and mode 400. `/api/health/github` says which |
| "GitHub App sign-in failed" in the worker's log | GitHub refuses the App's key, or its file cannot be used. Check `PRISM_GITHUB_APP_CLIENT_ID`, the key file, that the key is still listed in the App's settings on GitHub, and the server's clock (`timedatectl`). After replacing the file: `up -d --force-recreate worker`. Reviews wait up to three days and go on within 15 minutes. `/api/health/github` shows `degraded` until then |
| "no scanner finished" in the worker's log, reviews FAILED | `docker image ls`: is `prism-scanners:0.3.0` there? The health addresses stay green, so watch the log for this |
| "GitHub App token refused by PRISM" in its log | GitHub gave other permissions or repositories than requested. Run `prism-github-check` before any more reviews |
| "Review incomplete" | Open the review; it names the scanner or file that failed |
| Sign-in fails | The callback URL must match exactly; check the client secret |
| "GitHub rate limit" | Wait. The limit resets within an hour |
| Disk full | Check backups and Docker images (`docker image prune`) |

## 8. Security incident

**Serious:** someone could see another customer's data, a key or token left the server, a secret
appears unmasked in a review, or someone else controls the server. Do steps 1 and 2 at once, before
looking for the cause. **Not an incident:** a missed or wrong finding, a failed review, a short outage.

1. **Contain.** `docker compose … stop caddy` takes PRISM offline and keeps the evidence.
2. **Cut off GitHub.** Delete the App's private key and client secret in GitHub. If in doubt,
   suspend the App's installations. No one can then read repositories through PRISM.
3. **Keep evidence.** Save the logs and a database backup. Do not delete or rebuild yet.
4. **Work out** which workspaces, reviews and tokens were affected, from the audit log.
5. **Tell the customer** promptly and plainly: what happened, what was exposed, what to do. Legal
   deadlines may apply, so take professional advice.
6. **Recover** on a clean server with new keys. Write down the cause and the fix.
