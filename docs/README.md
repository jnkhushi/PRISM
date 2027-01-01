# PRISM architecture documents

Status: **APPROVED as written (2026-12-07).** Implementation starts at Phase 0. Open items still to settle are in [DEVELOPMENT_ROADMAP.md §8](DEVELOPMENT_ROADMAP.md).

Read them in this order:

1. [PROJECT_VISION.md](PROJECT_VISION.md): the problem, the principles, and what PRISM does not do
2. [REQUIREMENTS.md](REQUIREMENTS.md): requirements split into MVP, V1 and FUTURE
3. [SYSTEM_ARCHITECTURE.md](SYSTEM_ARCHITECTURE.md): components, trust boundaries, failure handling and **answers to the 10 critical questions**
4. [AGENT_ARCHITECTURE.md](AGENT_ARCHITECTURE.md): agent contracts and the verification protocol
5. [SECURITY_THREAT_MODEL.md](SECURITY_THREAT_MODEL.md)
6. [DATA_MODEL.md](DATA_MODEL.md)
7. [API_DESIGN.md](API_DESIGN.md)
8. [EVALUATION_PLAN.md](EVALUATION_PLAN.md)
9. [TECH_STACK_DECISIONS.md](TECH_STACK_DECISIONS.md): one decision record per technology choice
10. [DEVELOPMENT_ROADMAP.md](DEVELOPMENT_ROADMAP.md): phases, risks, what's left out of the MVP, and **the decisions that need approval**

Working documents (not part of the approved set):

- [EXECUTION_LOG.md](EXECUTION_LOG.md): the milestone of 2026-12-14, with test evidence and blockers at that time
- [GITHUB_APP_SETUP.md](GITHUB_APP_SETUP.md): registering the GitHub App and proving the connection with `prism-github-check`
- [GITHUB_VALIDATION.md](GITHUB_VALIDATION.md): the settings and the twelve tests of the first run against real GitHub, with the state of each
- [CUSTOMER_ONBOARDING.md](CUSTOMER_ONBOARDING.md): getting started, for customers
- [EVALUATION_RESULTS.md](EVALUATION_RESULTS.md): what PRISM finds and misses, measured
- [BILLING.md](BILLING.md): plans, limits, the payment provider and the test-mode checklist
- [SUPPORT.md](SUPPORT.md): how support works
- [RUNBOOK.md](RUNBOOK.md): running PRISM for a customer (set-up, backups, keys, incidents)
- [CUSTOMER_SECURITY_OVERVIEW.md](CUSTOMER_SECURITY_OVERVIEW.md): draft security overview for customers
- [CURRENT_STATUS.md](CURRENT_STATUS.md): **what is built now**, the approved D1–D4 decisions, and deviations from the design
- [P0_LICENCE_AND_TERMS.md](P0_LICENCE_AND_TERMS.md): scanner licence decision (O2, closed) and AI provider data terms (O3, not approved)
- [PROPOSAL_STREAMLIT_UI.md](PROPOSAL_STREAMLIT_UI.md): switch from React to a Streamlit thin client (Option B approved 2026-12-07; ZIP upload deferred)
- [DEPLOYMENT.md](DEPLOYMENT.md): Community Cloud demo steps and the later self-hosted deployment
- [UI_NOTES.md](UI_NOTES.md): what the UI contains now, its security rules, theme, motion limits and accessibility
