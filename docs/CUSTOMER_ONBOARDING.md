# Getting started with PRISM

For the person connecting PRISM to a team's GitHub. It takes about ten minutes, plus the time until
the operator activates your workspace.

**Before you start:** PRISM reviews Python on GitHub.com. It reads code, never changes or runs it.
Read [what it stores](CUSTOMER_SECURITY_OVERVIEW.md) and [what it misses](EVALUATION_RESULTS.md).

1. **Sign in** with GitHub on the address you were given. There is no separate password. Losing
   access to PRISM means recovering your GitHub account.
2. **Install the App.** Dashboard → *Install the GitHub App*. Choose *Only select repositories*
   and pick one or two. In an organisation, an owner may have to approve it.
   PRISM asks for read access to contents, pull requests and metadata. If GitHub shows any other
   permission, stop and tell us.
3. **Wait for activation.** You can already browse pull requests. Reviews, including the
   sample review, start after activation.
4. **Run a review.** Repositories → pick one → pick a pull request → *Start review*.
5. **Read the result.**

   | Verdict | Meaning |
   |---|---|
   | Confirmed | Fixed rules found enough evidence in the code itself |
   | Needs human review | A real signal that rules cannot settle. Someone should look |
   | Inconclusive | Something needed for a decision was missing |
   | Rejected | The evidence did not support it. The finding says why |

   Open a finding for the lines, the rule and the reasoning. Mark it *Correct* or *Wrong*: that is
   the most useful thing you can send us. **No findings does not mean the code is secure.**
6. **Share it.** Export as Markdown or JSON.
   An owner or admin can also switch on **automatic reviews** under the repository's pull requests.
   PRISM then reviews a pull request when it is opened, gets new commits or leaves draft. Each review
   counts towards the plan.
7. **Add your team.** They sign in with GitHub. Whoever can read a connected repository joins as a
   member and sees only the repositories GitHub lets them read. Owners give roles under Team.

| | Member | Admin | Owner |
|---|---|---|---|
| Start and read reviews | ✓ | ✓ | ✓ |
| Remove members, set retention, see activity and billing | | ✓ | ✓ |
| Change roles, pay, cancel, delete the workspace | | | ✓ |

**Who is the owner?** The workspace of your personal GitHub account is yours as soon as you sign in.
An organisation's workspace starts without an owner, because being an administrator of one repository
says nothing about the organisation. Sign in once, then tell the operator the GitHub name of the
person who should own it. The operator checks the request and assigns the role. Until then the team
can review, but nobody can manage members, pay or delete the workspace.

## Leaving

1. Export what you need: Settings → Prepare export.
2. Cancel the plan under Plan and billing.
3. Delete the workspace under Settings. This erases reviews, members and billing history at once.
4. Uninstall the App on GitHub: Settings → Applications.

If you only uninstall, access ends within the hour and the data is deleted after 30 days. Backups
keep deleted data until they expire, 7 days by default.

## Something is wrong

| You see | Try |
|---|---|
| A repository is missing | Is the App installed for it? Then *Refresh from GitHub* |
| "Waiting for activation" | Write to the operator |
| Review is partial | The report names the file or scanner that failed |
| Review failed: the App lacks a permission | An owner of the GitHub account accepts it: Settings → Applications → the PRISM App |
| Review failed: nothing was checked | No scanner finished. It does not count towards your plan; tell the operator |
| Monthly limit reached | Plan and billing shows when it starts again |
| A pull request was not reviewed automatically | The repository's page lists it with the reason |

See [SUPPORT.md](SUPPORT.md).
