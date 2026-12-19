# pretix-paymos

Official **Paymos Crypto Payments** payment provider plugin for [pretix](https://pretix.eu) (`pretix>=2024.1.0`).

Accept **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and gold-backed `XAUT`** across **13 mainnet networks** via [Paymos Hosted Checkout](https://paymos.io/docs/overview) with zero third-party runtime dependencies beyond pretix itself.

## Highlights

- **Custodial Merchant Ledger:** Paymos is a custodial crypto payment processor maintaining unified double-entry merchant balances per asset with no cards, no forced conversion, and no rolling reserves.
- **Transparent Pricing:** Standard **1.0%** incoming processing fee per settled incoming transfer (configurable `0-100%` payer fee pass-through; reduced down to **0.3%** on request for high-volume merchants) and no Paymos withdrawal commission (disclosed subsidised network fee only). See [Paymos Pricing](https://paymos.io/pricing).
- **5 Supported Assets:**
  - **4 stablecoins** (2 invoice decimal places): `USDT`, `USDC`, `USD1`, `DAI`
  - **1 gold-backed asset** (6 invoice decimal places): `XAUT`
- **Networks:** **13 mainnet invoice deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 Payment Channel & withdrawal networks** (`NEAR` and `SUI` are invoice deposit-only).
- **45 ISO 4217 Fiat Currencies:** Price tickets in your event's native fiat currency (including zero-decimal `JPY`, `KRW`, `VND`, `CLP` and three-decimal `BHD`, `KWD`) or directly in crypto; Paymos Hosted Checkout handles conversion and network selection automatically. See [Supported Currencies](https://paymos.io/docs/supported-currencies).
- **Self-Serve Onboarding:** Start testing in Sandbox or live in Production on `https://api.paymos.io` with no KYC/KYB gating at sign-up. See [Testing Guide](https://paymos.io/docs/testing).
- **Hardened Payment & Webhook Security:**
  - Single locked API origin `https://api.paymos.io` (Live vs. Sandbox selected purely by `pk_live_*` vs. `pk_test_*` keys) with TLS 1.2+, zero redirect following, monotonic wall-clock deadlines, and bounded response sizes.
  - Strict Hosted Checkout redirect allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
  - Constant-time `X-Webhook-Signature` HMAC-SHA256 verification across all `(secret, v1)` pairs with primary + previous `whsec_*` key rotation, configurable replay tolerance (`0..86400s`), bounded `<= 1 MiB` raw body reads, `event_id` deduplication, and RFC 9457 `ProblemDetails` error responses.

## Installation

Install `pretix-paymos` into your pretix Python environment:

```bash
pip install pretix-paymos
```

Restart your pretix web and worker processes. Because `pretix-paymos` registers the official `pretix.plugin` entry point (`pretix_paymos:PretixPluginMeta`), pretix discovers it automatically.

## Configuration

1. In your pretix organizer/event backend, open **Settings -> Plugins** and enable **Paymos Crypto Payments**.
2. Open **Settings -> Payment** and select **Paymos (Stablecoins & XAUT)**.
3. Configure your Paymos credentials from the [Paymos Merchant Dashboard](https://app.paymos.io):
   - **Paymos Project ID:** Your `prj_...` project identifier.
   - **Payment API Key:** `pk_live_*` for Production or `pk_test_*` for Sandbox (both connect to `https://api.paymos.io`).
   - **API Signing Secret:** Environment-matching `sk_live_*` or `sk_test_*` HMAC-SHA256 secret.
   - **Webhook Signing Secret:** Primary `whsec_*` secret for verifying `X-Webhook-Signature`.
   - **Previous Webhook Signing Secret (optional):** Keep active during zero-downtime webhook secret rotation.
   - **Webhook Replay Tolerance (seconds, optional):** Allowed webhook timestamp skew in `0-86400` seconds (default `300`).
   - **Preferred Deposit Network (optional):** Locks a deposit network for crypto-priced events (`USDT`, `USDC`, `USD1`, `DAI`, `XAUT`). Automatically omitted for fiat-priced events so attendees can choose their preferred asset and network on Hosted Checkout.
   - **Customer Fee Pass-Through (%) (optional):** Integer `0-100` controlling the portion of the incoming processing fee paid by the attendee.
4. Register your event webhook URL in the [Paymos Merchant Dashboard](https://app.paymos.io):

   ```text
   https://<your-pretix-domain>/<organizer>/<event>/paymos/webhook/
   ```

   Subscribe to invoice and withdrawal/refund events as documented in the [Paymos Webhooks Guide](https://paymos.io/docs/webhooks) and [Webhook Verification Reference](https://paymos.io/docs/webhooks/verify).

## Supported Payment Lifecycle

- **Checkout Redirect (`execute_payment`):** Creates a Paymos invoice via `POST /v1/invoices` using the strict 8-field allowlist (`project_id`, `amount`, `currency`, `external_order_id`, optional `network` for crypto currencies, optional `customer_fee_percent`, optional `client_id`, optional `products`), validates the returned `payment_url` against the Hosted Checkout allowlist, and redirects the attendee.
- **Order Confirmation (Webhook):** Confirms the `OrderPayment` on verified `invoice.paid` and `invoice.paid_over` webhooks with `event_id` deduplication.
- **Expiration, Underpayment & Cancellation (`cancel_payment` / Webhook):** Cancels pending invoices via `POST /v1/invoices/{id}/cancel` with a required `reason` payload, reconciles canonical `invoice.expired`, `invoice.underpaid`, and `invoice.cancelled` webhooks without reverting confirmed payments, and records `invoice.paid_late` observations idempotently without mutating order state.
- **Server-Calculated Refunds (`execute_refund` / Webhook):** Initiates full or overpayment refunds via `POST /v1/refunds` using the payment's `inv_*` invoice ID (Paymos calculates the refund asset, network, and amount server-side; arbitrary partial refund amounts are not supported) and reconciles canonical `withdrawal.completed`, `withdrawal.failed`, `withdrawal.cancelled`, and `withdrawal.completion_rewound` refund webhooks.

## Development & Testing

`pretix-paymos` uses only the Python 3.10+ standard library at runtime, so the complete test suite (including all 20/20 Paymos SDK conformance vectors, loopback HTTP Slowloris/redirect tests, and mock pretix lifecycle tests) runs without needing a PostgreSQL or Django server:

```bash
python -m pip install -e ".[dev]"
pytest -v
```

## Documentation & Links

- [Paymos API Overview](https://paymos.io/docs/overview)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Paymos Webhooks](https://paymos.io/docs/webhooks)
- [Paymos Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Paymos Supported Currencies](https://paymos.io/docs/supported-currencies)
- [Paymos Error Codes](https://paymos.io/docs/errors/codes)
- [Paymos Testing Guide](https://paymos.io/docs/testing)
- [Paymos Terms of Service](https://paymos.io/terms)
- [Paymos Privacy Policy](https://paymos.io/privacy)
- [Source Repository](https://github.com/Paymos-labs/pretix-paymos)
- [Changelog](https://github.com/Paymos-labs/pretix-paymos/blob/main/CHANGELOG.md)
- [Security Policy](https://github.com/Paymos-labs/pretix-paymos/blob/main/SECURITY.md)

## License

MIT License. Copyright (c) 2026 Paymos Labs. See [LICENSE](https://github.com/Paymos-labs/pretix-paymos/blob/main/LICENSE).
