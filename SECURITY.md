# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io**.

Do not open public GitHub issues for suspected security vulnerabilities. Include:

- Affected `pretix-paymos` and `pretix` versions
- Clear reproduction steps or proof-of-concept
- Potential impact assessment

We acknowledge vulnerability reports within 2 business days and coordinate disclosure once a fix is released.

## Security Architecture

- **Locked API origin:** All production and sandbox requests target `https://api.paymos.io` over TLS 1.2+ with hostname verification enabled and HTTP redirects strictly disabled.
- **Canonical HMAC-SHA256 request signing:** Every signed request sends `Authorization: HMAC-SHA256 {api_key}:{base64_hmac_sha256}` and `X-Request-Timestamp`, with strict route-vs-role and environment checks (`GET /v1/time` unsigned, `pk_*` for payments/refunds, `rk_*` for balances/withdrawals, `*_test_*` for `/v1/sandbox/*`, rejecting `wgt_*`).
- **Hosted Checkout URL allowlist:** Returned `payment_url` values are strictly allowlisted to `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` before redirecting attendees.
- **Webhook verification:** `PaymosWebhookView` reads bounded raw bytes (`<= 1 MiB`), verifies `X-Webhook-Signature` in constant time across all `(secret, v1)` pairs (supporting primary + optional previous `whsec_*` secret rotation and configurable replay tolerance `0..86400s`), deduplicates `event_id`, and emits RFC 9457 `ProblemDetails` without leaking internal exception messages or configuration details.
- **Secret redaction:** All error summaries and display helpers pass through a linear-time O(N) multi-pass secret redactor covering raw, percent-encoded, and Unicode-escaped credentials.
