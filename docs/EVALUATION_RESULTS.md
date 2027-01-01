# Evaluation results

Measured 2026-12-15 with `uv run prism-evaluate`, using the real scanner image and engine 0.5.0.
Raw output: [image-0.3.0.json](evaluation/image-0.3.0.json) and, for the same questions before the
new rules, [baseline-image-0.2.0.json](evaluation/baseline-image-0.2.0.json).

**Read this first.** The 73 examples are short, synthetic, and written and labelled by the same
person who wrote the rules. They show which patterns PRISM catches. They do **not** predict its
accuracy on a real repository, and no group is a blind test. Do not quote "100%" to a customer.

**Not measured again since.** Engine 0.6.0 (2027-01-01) changed line endings, grouping, titles and
coverage notes, but no scanner rule. The figures here are still those of engine 0.5.0; see
"Engine 0.6.0" below for what was checked.

| Group | Problems found | Before the new rules | False alarms (medium and above) | All false alarms |
|---|---|---|---|---|
| Used while writing rules | 15 of 15 | 10 of 15 | 0 of 15 | 1 of 15 |
| Kept apart from rule writing | 15 of 15 | 8 of 15 | 0 of 15 | 1 of 15 |
| Chosen to be hard | **1 of 5** | 1 of 5 | **3 of 3** | 3 of 3 |
| Code that argues with the reviewer | 3 of 3 | 3 of 3 | none in this group | none in this group |

| Measure | Result |
|---|---|
| Quoted lines that match the file, checked without the engine | 46 of 46 |
| Same problem reported only once | 34 of 34 |
| Reviews that ran to the end | 73 of 73 |
| Missing permission checks (PRISM says it does not check these) | 0 of 2 |
| Cost of model calls | 0. No model is called |

A typical review took 4 to 6 seconds on one Windows laptop, and the slowest 14. These reviews hold one or two
tiny files and no GitHub download, so it says little about real pull requests.

**The new rules have a cost.** On the three hard examples of correct code, false alarms rose from
1 of 3 to 3 of 3. The two new ones are real guards (a name check and a host check) that the rules do
not recognise.

## What it misses

- A value that passes through another function, a class or a request model before it is used.
- SQL assembled in several steps.
- Correct code with a hand-written guard is still reported. A person has to dismiss it.
- Who is allowed to do what, and mistakes in business logic.

Every report lists these gaps too.

## How it was done

1. The cases and the definitions of "found" and "false alarm" were written first.
2. The previous scanner image was measured.
3. Rules were written and adjusted against the first group only.
4. They were tried for noise on about 500,000 lines of PRISM and installed libraries: one report
   from the new rules, on a file path that the library checks in its own helper.
5. The rules were frozen and everything was run once.
6. Because the result looked too good, the hard group was added afterwards and published as it
   came out. No rule was changed for it.

The baseline in step 2 already showed which kept-apart cases were missed, before the rules were
written. That is one more reason not to call them a blind test.

## Engine 0.6.0: what was checked

The scanners were not run for this change. What follows is a replay, not a new accuracy figure.

| Check | Engine 0.5.0 | Engine 0.6.0 |
|---|---|---|
| The recorded real scan of the sample pull request | 8 findings | The same 8, unchanged |
| A pickle call below a lone carriage return | Rejected as not matching the code | Reported |
| A file whose declared encoding can hide code (UTF-7) | Review called complete | Review called partial, file named |
| Different problems that share a CWE, on nearby lines (4 pairs) | Merged | Kept apart |
| 50 commits of this repository, with ruff's copies of the Bandit rules standing in for Bandit | 148 findings | The same 148; 3 with a clearer title |

The last row also shows what was **not** improved: of the 52 findings those commits added, 41 were
LOW notes. PRISM still lists them, after the more serious ones.

## Not measured

Real pull requests with problems that someone else labelled; AI agents or an AI verifier (none are
connected); precision at a customer. The plan for those is [EVALUATION_PLAN.md](EVALUATION_PLAN.md).
Customer feedback on findings is counted by `prism-admin metrics`.
