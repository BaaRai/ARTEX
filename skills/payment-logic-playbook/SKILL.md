---
name: payment-logic-playbook
description: "Invoke when testing money paths: checkout, cart, coupons, refunds, wallets, credits, subscriptions and currency handling. Proves the financial effect with captured before and after state rather than with a manipulated request alone. Covers price and quantity tampering, coupon and discount stacking, refund and partial-capture abuse, negative and fractional values, currency confusion, and the race conditions that duplicate value. Includes the safety limits for testing against real payment systems."
---

# Payment and business logic playbook

The request that looks wrong is not the finding. The order total, the balance, or the
credit that changed is the finding.

## Safety limits

- Use **test accounts and test payment methods** wherever the target offers them.
- Prove the minimum: one unit of value, not a thousand.
- Never complete a real payment, never move real money, never drain a balance. If the
  only way to prove a flaw is to cause real loss, stop and record what would be needed.
- Prefer reading state over mutating it: if the order confirmation shows the manipulated
  total, you do not need to pay it.

## Price and quantity

- **Client-supplied price.** Send `price`, `amount`, `unit_price`, `total` in the cart
  request. Success is the order created at your number.
- **Negative and fractional quantities.** `-1` often turns a charge into a credit;
  `0.0001` can slip past rounding checks.
- **Currency confusion.** Change the currency code on a fixed-price item, or send a
  currency the price table does not cover.
- **Rounding.** Repeated small operations that accumulate in your favour.

## Coupons and discounts

- **Stacking.** Apply two coupons where the UI allows one; apply the same coupon twice.
- **Reuse.** A single-use coupon used again, or used across accounts.
- **Self-referral.** Referral credit from an account you control.
- **Coupon on the wrong item.** A high-value coupon applied to an excluded product.
- **Case and whitespace.** `SAVE10`, `save10`, `SAVE10 ` treated as different codes.

## Refunds and fulfilment

- **Refund without return**, or refund of an amount larger than the charge.
- **Partial capture** then full refund.
- **Double refund** via two concurrent requests — this is the race case.
- **Order state machine.** Move an order to `paid` or `shipped` by calling the transition
  directly.
- **Cancel after ship**, or re-open a closed order.

## Wallets and credits

- **Transfer to self**, negative transfers, transfer without sufficient balance.
- **Credit rounding** on repeated small operations.
- **Balance read from the client.** A `balance` field in the request that the server
  trusts.

## Races on money

Any operation that must happen once — redeem, withdraw, refund, apply credit — is a race
candidate. Fire concurrent requests and look for two effects from one allowance. Prove it
with both responses, and state the concurrency you used.

## The proof

Capture three things: the request you manipulated, the server's response showing the
accepted value, and a subsequent read (order detail, balance, receipt) confirming the
effect persisted. Bind the manipulation and the confirming read as `proof`. State the
before and after numbers explicitly — "$120 order created for $0.01" — because that
sentence is what a triager can verify.

## What is not a finding

- A manipulated request rejected by the server.
- A price shown wrong in the UI but charged correctly.
- A theoretical rounding error too small to matter.
- Anything you could only do because you had the merchant's own credentials.
