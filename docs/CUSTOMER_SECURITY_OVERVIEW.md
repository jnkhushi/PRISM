# PRISM: security overview for customers

Updated 2026-12-29. **Draft. Review it against the real deployment before sending it.** PRISM
holds no security certification and has had no outside security audit.

## What PRISM can access

| Question | Answer |
|---|---|
| GitHub permissions | Read-only: repository contents, pull requests and metadata. PRISM cannot push, comment, approve or merge. |
| Which repositories | Only those your GitHub administrator selects when installing the App |
| Who sees results | Only people who can currently open that repository on GitHub. PRISM asks GitHub again at least every 10 minutes while they use it. |
| Is our code executed? | No. PRISM reads it, never runs it and never installs its dependencies. |
| Is our code sent to an AI model? | No. No AI model is connected. If that changes, it would need your written opt-in first. |

## What happens to your code

1. When someone starts a review, PRISM asks GitHub for a short-lived key limited to that one
   repository.
2. It downloads only the files the pull request changes, before and after the change.
3. Scanners read a temporary copy in a container with no network access.
4. The copy is deleted when the scan ends. Between reviews, the worker regularly
   looks for copies left by a crash and removes those older than a scan can last.

## What is stored

| Data | Kept for |
|---|---|
| Findings, with a few lines of code around each one | 90 days by default, or until you delete them |
| File names, commit IDs, pull request titles and review history | Same |
| GitHub user names, IDs and encrypted sign-in tokens | Until the person disconnects or deletes their account |
| Security log: who did what, with shortened IP addresses and no code | 1 year |
| Members and roles, plan, invoices, number of reviews | Until the workspace is deleted; usage at most 400 days |
| Backups of all of the above | 7 days. Deleted data stays in backups until they expire. |

Secrets that the scanners detect are masked before anything is stored. A secret that no scanner
recognises could still appear in the stored lines around another finding.

You can export or permanently delete a repository's reviews in Settings (repository
administrators). An owner can delete the whole workspace. Any person can disconnect or delete their
account. If the App is uninstalled, the data is deleted after 30 days.

## How it is protected

HTTPS only; encrypted GitHub tokens; sign-in through GitHub; a database with no internet access that
keeps customers apart by itself, as a second check behind PRISM's own;
scanners without network, with limited memory, time and permissions; a web page process that holds
no secrets.

## Known limits

- PRISM is an early product operated by one person. There is no guaranteed uptime or 24/7 support.
- It runs on one server. Disk encryption and off-site backups depend on the final hosting choice.
- **PRISM misses vulnerabilities. Zero findings does not mean the code is secure.**
- It checks Python code patterns and secrets in changed files. It does not check dependencies,
  follows data only inside one function, does not check permissions, and does not replace a penetration test or your own review.

## Who else handles the data

GitHub (you already use it), the hosting provider, **not chosen yet**, and Dodo Payments if you pay
online: it receives your billing details, and PRISM never sees a card number. No code or finding goes
to the payment provider. This list will be
completed before any customer connects.
