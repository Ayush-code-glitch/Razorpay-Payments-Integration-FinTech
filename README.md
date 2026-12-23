# Mamo Razorpay repayments

A small, server-backed repayment demo for shop owners. The default payment provider is Razorpay; configure **Test mode** API credentials before accepting a payment. Orders and refunds are created server-side, payment signatures are verified on the server, and signed webhooks update an idempotent payment history.

## Requirements

- Node.js 20.11 or later
- A Razorpay account with Test mode enabled for a real sandbox checkout

## Local setup

```powershell
npm install
Copy-Item .env.example .env
```

In the Razorpay Dashboard, switch to **Test mode**, create API keys, and set `RAZORPAY_KEY_ID` and `RAZORPAY_KEY_SECRET` in `.env`. Keep API and webhook secrets private; do not commit `.env`. Then run:

```powershell
npm start
```

Open `http://localhost:3000`, create an account, and submit a repayment. Razorpay Checkout opens in test mode. Use a test payment method from Razorpay's [test card](https://razorpay.com/docs/payments/payments/test-card-details/) or [UPI test data](https://razorpay.com/docs/payments/payments/test-upi-details/) pages. The app captures authorized payments server-side before marking them paid.

For webhooks, configure a webhook under **Account & Settings → Webhooks** while still in Test mode. Set its URL to `https://<public-test-host>/webhooks/razorpay`, select `payment.authorized`, `payment.captured`, `payment.failed`, `refund.created`, `refund.processed`, and `refund.failed`, then copy its separate webhook secret to `RAZORPAY_WEBHOOK_SECRET`. The app's local endpoint is `http://localhost:3000/webhooks/razorpay`, but Razorpay cannot deliver webhooks directly to localhost. For local testing, expose the app through a public staging host or a supported tunnel such as [zrok](https://netfoundry.io/docs/zrok/get-started/), then use the tunnel's HTTPS URL with `/webhooks/razorpay`. Razorpay blocks localhost and several commonly used tunnel domains; see its [webhook testing guide](https://razorpay.com/docs/webhooks/validate-test/). The endpoint verifies the HMAC against the exact raw request body and deduplicates by `X-Razorpay-Event-Id`.

You can still test order creation and Checkout without a webhook URL; webhook delivery is asynchronous and is not required for the Checkout callback and server-side signature verification. The local automated suite exercises webhook verification and idempotency directly.

## Automated end-to-end tests

```powershell
npm test
```

Playwright starts an isolated local server with a test-only payment adapter. The journey creates an account, creates and captures a test order through the same signature-verification path, checks payment history, sends a signed webhook twice, and issues a refund. This adapter is only enabled when both `NODE_ENV=test` and `PAYMENT_GATEWAY=mock`; it cannot be enabled in a normal development or production process. It simulates Razorpay for automation and does not move money or prove that live Razorpay credentials work.

## Payment and reliability notes

- The browser never supplies the amount to Razorpay directly: the server validates integer paise, creates the Razorpay order, and returns its provider ID.
- Razorpay Checkout's callback is not trusted by itself. The server verifies the order/payment HMAC, fetches the provider payment, checks amount/currency/order ownership, and captures an authorized payment before recording it.
- Order and refund POSTs require a UUID `Idempotency-Key`. A repeated successful order request returns its existing provider order. For an ambiguous provider timeout, the attempt is marked `unknown` and is not resubmitted automatically; check Razorpay Dashboard before starting a new attempt.
- Refund amounts cannot exceed the captured balance after pending and completed refunds. A refund request with an ambiguous provider response is marked `unknown`; check the Razorpay Dashboard before retrying. Refunds are reflected as processed when confirmed by the provider response or webhook.
- Payment history and refund operations are scoped to the signed-in account. Passwords are scrypt-hashed, session cookies are HTTP-only and same-site, state-changing requests require a CSRF token, and auth attempts are rate-limited.
- This is a demo foundation, not a complete lending ledger or production account system. Before launch, add operational reconciliation/alerts, account recovery and support workflows, production database backups, stricter deployment controls, and independent security/compliance review. Serve it only over HTTPS in production.

## Recording a real sandbox flow

Set the Razorpay Test mode keys in `.env`, start the app, complete checkout with Razorpay's test payment details, and record the visible browser flow. The Playwright mock-mode demo is deliberately labelled and must not be presented as a real Razorpay sandbox transaction.
