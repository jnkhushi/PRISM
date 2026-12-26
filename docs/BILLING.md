# Billing

Updated 2026-12-15. **No payment account exists, no real or test payment has been made, and live
payments are switched off in code.** Everything here was tested against a simulated provider.

## How it works

| Plan | Reviews a month | Sold how |
|---|---|---|
| Evaluation | 10 | Free, after the operator activates the workspace |
| Team | 100 | Online or by invoice |
| Growth | 400 | Online or by invoice |

- One price per workspace, not per person. Prices are settings; the page says "not set yet" until
  you choose them.
- A review counts when it starts and is given back if it fails. Deleting it does not give it back.
- The daily limit still applies, to stop runaway use.
- After a failed payment, reviews continue for 7 days and then pause. Nothing is deleted.
- A larger plan starts at once. A smaller plan, or a cancellation, starts at the next renewal.
- A provider's webhook is only a hint: PRISM then asks the provider what is true and stores that.
  An hourly check catches lost webhooks.

**Without any provider**, record what you agreed and were paid outside PRISM:

```bash
prism-admin set-plan acme team --until 2027-03-31
prism-admin record-invoice acme INV-1 4900 USD --status PAID
prism-admin end-plan acme
```

## Payment provider

Online payment goes through Dodo Payments, which sells as the merchant of record and hosts the payment
page. The adapter is `src/prism/billing/dodo.py`; another provider means writing one more file with
the same nine functions (`BillingProvider` in `src/prism/billing/provider.py`). Check fees, payout and
whether you are eligible with the provider itself.

## Trying test mode (needs a provider account)

Dodo wants a website with prices, terms, a privacy policy, a refund policy and a contact before it
approves live payments. Test mode comes first:

1. Create the account and accept its terms.
2. In test mode, create two monthly products and one webhook to
   `https://<domain>/api/webhooks/billing`.
3. Set `PRISM_BILLING_PROVIDER=dodo`, the test key, the webhook secret, both product IDs and both
   price texts in `deploy/production.env`. Never send them by message or commit them.
4. Check each of these, because only the documentation has been read so far:
   - [ ] buying a plan shows it in PRISM within minutes
   - [ ] the subscription is tied to the right workspace
   - [ ] upgrade, downgrade, cancel and "keep the subscription"
   - [ ] a declined card pauses reviews after 7 days
   - [ ] the same webhook sent twice changes nothing
   - [ ] a refund in Dodo's dashboard

A live key is refused until `PRISM_BILLING_LIVE_APPROVED=true`. Set that only after the checks
above, reviewed legal texts and an accountant's advice.

## Not built

Refunds inside PRISM, extra review packs, yearly plans, coupons and per-person prices.
