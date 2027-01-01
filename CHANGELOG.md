# Changelog

All notable changes to `pretix-paymos` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.4] - 2027-01-01

- fix(plugins): enforce fail-closed auth, refund/lock guards, and invoice ownership across 23 plugins

## [1.0.3] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.2] - 2026-12-28

- fix(plugins): make CI and tests version-agnostic across 6 Tier-2 mirrors

## [1.0.1] - 2026-12-28

- fix(plugins): document cross-environment isolation releases for 9 newly onboarded mirrors

### Security
- Enforce strict active-environment (`live` vs `sandbox`) isolation and strict boolean `is_test` verification across `PaymosWebhookView` and `PaymosPaymentProvider` so sandbox events cannot confirm live orders.

## [1.0.0] - 2026-12-19

### Added

- Official pretix payment provider plugin (`pretix-paymos`) registered via the `pretix.plugin` entry point (`pretix_paymos:PretixPluginMeta`, category `PAYMENT`, compatible with `pretix>=2024.1.0`).
- `PaymosPaymentProvider` supporting Paymos Hosted Checkout redirects (`POST /v1/invoices` with strict 8-field allowlist and Hosted Checkout URL allowlist verification), invoice cancellation (`POST /v1/invoices/{id}/cancel` with required `reason`), and server-calculated full/overpayment refunds (`POST /v1/refunds` with `inv_*` invoice IDs).
- CSRF-exempt `PaymosWebhookView` with `<= 1 MiB` bounded raw body reads, constant-time `X-Webhook-Signature` verification across all `(secret, v1)` pairs, primary + previous `whsec_*` rotation, configurable replay tolerance (`0..86400s`), `event_id` deduplication, and RFC 9457 `ProblemDetails` error responses.
- Zero-dependency Python 3.10+ stdlib Paymos API client locked to `https://api.paymos.io` with TLS 1.2+, redirect refusal, monotonic wall-clock deadlines across headers and streaming bodies, bounded response caps, and strict route-vs-role/environment validation.
- Unified linear-time O(N) multi-pass secret redactor and full 20/20 Paymos SDK conformance vector verification suite.
