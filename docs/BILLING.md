# Billing

Updated 2026-12-29. **No payment account exists, no real or test payment has been made, and live
payments are switched off.** Everything here was tested against a simulated provider.

## How it works

| Plan | Reviews a month | Sold how |
|---|---|---|
| Evaluation | 10 | Free, after the operator activates the workspace |
| Solo | 40 | Online or by invoice |
| Team | 100 | Online or by invoice |
| Growth | 400 | Online or by invoice |

- One price per workspace, not per person. Prices are settings; the page says "not set yet" until
  you choose them.
- A review counts when it starts and is given back if it fails. Deleting it does not give it back.
- The daily limit still applies, to stop runaway use.
- After a failed payment, reviews continue for 7 days and then pause. Nothing is deleted.
- A larger plan starts at once. A smaller plan, or a cancellation, starts at the next renewal.
- A provider's webhook is only a hint: PRISM then asks the provider what is true and stores that.
  An hourly check catches lost webhooks. It also looks for purchases of the last 35 days that PRISM
  never heard of, because the provider stops repeating a webhook after about a day.
- A refund or a dispute changes the state of the payment in the billing history. It does not end the
  plan: cancel the subscription too if you want that.
- An abandoned payment page blocks a new purchase for one hour at most.

Limits are checked by the API and the worker, not by the pages.

**Without any provider**, record what you agreed and were paid outside PRISM:

```bash
prism-admin set-plan acme team --until 2027-03-31
prism-admin record-invoice acme INV-1 4900 USD --status PAID
prism-admin end-plan acme
```

## Payment provider

Online payment goes through Dodo Payments, which sells as the merchant of record and hosts the payment
page. The adapter is `src/prism/billing/dodo.py`; another provider means writing one more file with
the same ten functions (`BillingProvider` in `src/prism/billing/provider.py`). Check fees, payout and
whether you are eligible with the provider itself.

## Trying test mode (needs a provider account)

Dodo wants a website with prices, terms, a privacy policy, a refund policy and a contact before it
approves live payments. Test mode comes first:

1. Create the account and accept its terms.
2. In test mode, create one monthly product without a trial for each plan you want to sell, and one
   webhook to `https://<domain>/api/webhooks/billing` that sends every event.
3. Set `PRISM_BILLING_PROVIDER=dodo`, the test key, the webhook secret, the product IDs and the
   price texts in `deploy/production.env`. Team is required, Solo and Growth are optional. A price
   must have exactly this form: `USD 10 per month`. Never send the key or secret by message or
   commit them.
4. Run `docker compose … run --rm api prism-billing-check`. It only reads. It compares each
   product's price, currency and interval with the text customers see, and checks the webhook.
5. Check each of these, because only the documentation has been read so far:
   - [ ] buying a plan shows it in PRISM within minutes
   - [ ] the subscription is tied to the right workspace
   - [ ] upgrade, downgrade, cancel and "keep the subscription"
   - [ ] a declined card pauses reviews after 7 days
   - [ ] the same webhook sent twice changes nothing
   - [ ] with the webhook switched off, a purchase still shows within about an hour
   - [ ] a full and a partial refund in Dodo's dashboard, each shown in the billing history
   - [ ] an abandoned payment page, then a second purchase an hour later
   - [ ] deleting a workspace that has a subscription ends the subscription

## Going live

PRISM refuses a live key until `PRISM_BILLING_LIVE_APPROVED=true` **and** `PRISM_TERMS_URL`,
`PRISM_PRIVACY_URL`, `PRISM_REFUND_URL` and `PRISM_SUPPORT_EMAIL` are set. Set them only after every
check above, a legal review and an accountant's advice.

Test and live are separate at the provider: its own key, webhook secret, products and prices. PRISM
stores which one a subscription came from. After the switch, test subscriptions end, test payments
disappear from the billing history, and nobody keeps a paid plan they did not pay for.

1. Create the live products, the live webhook and the live key.
2. Replace all of them in `deploy/production.env` at once, then `up -d`.
3. Run `prism-billing-check`. It must say `LIVE MODE` and pass.
4. Buy the smallest plan yourself with a real card. Check the plan, the billing history and the
   provider's receipt. Then refund it and check that both show the refund.
5. Only then offer it to a customer.

## Not built

Refunds inside PRISM, extra review packs, yearly plans, coupons and per-person prices.
