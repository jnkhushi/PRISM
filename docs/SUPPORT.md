# Support

Updated 2026-12-29. PRISM is run by one person. There is no guaranteed response time and no
support outside working hours. **The support address is not chosen yet**; once it is, it is shown
under Help (`PRISM_SUPPORT_EMAIL`).

**Send:** the review ID or the error ID from the page, what you expected and what happened.
**Never send:** code, credentials, tokens or private keys.

## For the operator

| Kind | Example | Aim to answer (not a promise to customers) |
|---|---|---|
| Security | Someone can see another customer's data | Same day. Follow RUNBOOK section 8 |
| Blocked | Nobody can sign in, reviews never finish | Next working day |
| Payment | Charged twice, a refund, a plan that does not appear | Next working day |
| Question | A wrong finding, how something works | Three working days |

1. Run `prism-admin check`, then search the logs for the ID.
2. For a wrong finding: ask for the rule name and the verdict shown. If the pattern matters, write a
   new example of your own in `src/prism/evaluation/cases.py`. Never copy customer code into this
   public repository.
3. For a payment: ask for the payment reference from the billing history, never for card details. Look
   it up at the provider and refund there; PRISM shows the refund once
   the provider's webhook arrives. If the plan is wrong, run `prism-billing-check`.
4. Write down what was wrong and tell the customer when it is fixed.

Keep support messages no longer than needed; they hold personal data.
