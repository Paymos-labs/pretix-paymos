"""Security tests for the unified O(N) redactor and strict route-vs-role/env validation."""

from __future__ import annotations

import time

import pytest

from pretix_paymos.redactor import (
    REDACTED,
    KeyEnvironment,
    KeyRole,
    classify_api_key,
    mask_key,
    redact_and_truncate,
    redact_secrets,
    validate_api_secret,
    validate_credential_pair,
    validate_webhook_secret,
)
from pretix_paymos.signing import sign_request, validate_key_for_route


def _synth_live_secret(suffix: str) -> str:
    return "sk_" + "live_" + suffix


def _synth_live_key(prefix: str, suffix: str) -> str:
    return prefix + "_live_" + suffix


def test_redactor_defeats_pass0_prefix_blinding_percent_and_unicode_escapes() -> None:
    # Percent-encoded tail right after raw prefix must NOT blind the suffix.
    raw_pct = "err: " + _synth_live_secret("abc%31%32%33tail")
    out_pct = redact_secrets(raw_pct)
    assert out_pct == f"err: {REDACTED}"
    assert "tail" not in out_pct
    assert "123" not in out_pct

    # Double percent-encoded special char inside secret body.
    raw_double_pct = "err: " + _synth_live_secret("abc%2523tail")
    out_double_pct = redact_secrets(raw_double_pct)
    assert out_double_pct == f"err: {REDACTED}"
    assert "tail" not in out_double_pct

    # JSON \uXXXX escape mid-token.
    raw_json_u = "err: " + _synth_live_secret(r"foo\u0062ar_tail")
    out_json_u = redact_secrets(raw_json_u)
    assert out_json_u == f"err: {REDACTED}"
    assert "tail" not in out_json_u

    # Braced \u{...} Unicode escape mid-token.
    raw_braced = "err: " + _synth_live_secret(r"foo\u{62}ar_tail")
    out_braced = redact_secrets(raw_braced)
    assert out_braced == f"err: {REDACTED}"
    assert "tail" not in out_braced

    # Double-escaped JSON \\u0073 prefix blinding.
    raw_double_u = r"err: \\u0073k_test_hidden_value_99"
    out_double_u = redact_secrets(raw_double_u)
    assert "hidden_value_99" not in out_double_u
    assert REDACTED in out_double_u

    # Percent-encoded prefix character.
    raw_enc_prefix = "err: s%6b_test_encoded_prefix_99"
    assert redact_secrets(raw_enc_prefix) == f"err: {REDACTED}"

    # Deeply nested escape evasion (> 6 passes: 7x percent-encoded 'k') fails closed to [REDACTED].
    deep_nested = "s%25" + ("25" * 6) + "6b_test_deep"
    assert redact_secrets(deep_nested) == REDACTED


def test_redactor_h5_leading_zero_braced_unicode_and_l3_escaped_quotes() -> None:
    # H5: Leading-zero braced Unicode escapes (\u{00000073} == 's', \u{0000072} == 'r').
    raw_secret = r"err: \u{00000073}k_test_leading_zero_99"
    out_secret = redact_secrets(raw_secret)
    assert "leading_zero_99" not in out_secret
    assert REDACTED in out_secret

    raw_bearer = r"hdr=Beare\u{0000072} eyJhbGciOiJIUzI1NiJ9.payload.sig"
    out_bearer = redact_secrets(raw_bearer)
    assert "eyJhbGci" not in out_bearer
    assert REDACTED in out_bearer

    # L3: JSON-escaped double quotes around secret must keep quotes intact and redact secret cleanly.
    escaped_json = r'{\"secret\":\"sk_test_quoted_val_99\",\"ok\":true}'
    out_json = redact_secrets(escaped_json)
    assert "quoted_val_99" not in out_json
    assert out_json == r'{\"secret\":\"[REDACTED]\",\"ok\":true}'


def test_redactor_h6_literal_and_decoded_percent_before_non_hex_tail() -> None:
    for sample in (
        "err: sk_test_abc%xyz_tail_99",
        "err: sk_test_abc%25xyz_tail_99",
        "err: sk_test_a#b!c@d$e%f",
    ):
        out = redact_secrets(sample)
        assert out == f"err: {REDACTED}", f"Failed to redact full token for {sample!r} -> {out!r}"
        assert "tail_99" not in out


def test_redactor_m1_preserves_auth_prose_stopwords_while_redacting_tokens() -> None:
    prose_samples = (
        "Basic authentication failed due to missing header.",
        "Basic credentials are required.",
        "Bearer token verification failed.",
        "HMAC-SHA256 signature verification mismatch.",
        "HMAC-SHA256 signing header invalid.",
    )
    for prose in prose_samples:
        assert redact_secrets(prose) == prose

    # Real tokens, JWTs, mixed-case Base64, and key:sig remain strictly redacted.
    assert "dXNlcjpwYXNz" not in redact_secrets("Basic dXNlcjpwYXNz")
    assert "eyJhbGci" not in redact_secrets("Bearer eyJhbGciOiJIUzI1NiJ9.a.b")
    assert "pk_test_k" not in redact_secrets("HMAC-SHA256 pk_test_k:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=")


def test_r2_h1_adjacent_repeated_and_mixed_auth_scheme_keywords() -> None:
    sig = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    jwt = "eyJhbGciOiJIUzI1NiJ9.AbCdEf123456.ZyXwVu987654"
    b64 = "dXNlcjpwYXNz"

    cases = [
        (f"HMAC-SHA256 HMAC-SHA256 pk_test_k:{sig}", ("pk_test_k", "AS+pbf8")),
        (f"HMAC-SHA256+HMAC-SHA256+pk_test_k:{sig}", ("pk_test_k", "AS+pbf8")),
        (f"Bearer Bearer {jwt}", ("eyJhbGci", "ZyXwVu")),
        (f"Bearer+Bearer+{jwt}", ("eyJhbGci", "ZyXwVu")),
        (f"Basic Basic {b64}", (b64,)),
        (f"Basic+Basic+{b64}", (b64,)),
        (f"Bearer HMAC-SHA256 pk_test_k:{sig}", ("pk_test_k", "AS+pbf8")),
        (f"Basic Bearer {jwt}", ("eyJhbGci", "ZyXwVu")),
        (f"HMAC-SHA256 Basic {b64}", (b64,)),
    ]
    for sample, forbidden_frags in cases:
        redacted = redact_secrets(sample)
        assert REDACTED in redacted, f"Expected redaction for {sample!r} -> {redacted!r}"
        for frag in forbidden_frags:
            assert frag not in redacted, f"Leaked {frag!r} in {redacted!r}"
        assert redact_secrets(redacted) == redacted


def test_r2_h2_quadratic_dos_guard_on_repeated_basic_plus_inputs() -> None:
    for payload in (
        ("Basic+" * 4000) + "!",
        ("Basic+foo+" * 4000) + "!",
    ):
        t0 = time.monotonic()
        out = redact_secrets(payload)
        elapsed = time.monotonic() - t0
        assert elapsed < 0.5, f"Quadratic slowdown detected: {elapsed:.3f}s"
        assert out == payload

    # Valid Basic secret right after adversarial prefix is still caught cleanly in O(N).
    mixed = ("Basic+foo+" * 2000) + "!Basic+dXNlcjpwYXNz"
    t0 = time.monotonic()
    out_mixed = redact_secrets(mixed)
    assert (time.monotonic() - t0) < 0.5
    assert "dXNlcjpwYXNz" not in out_mixed
    assert out_mixed.endswith(f"!Basic+{REDACTED}")


def test_r2_m1_unbounded_leading_zeros_in_braced_unicode_escape() -> None:
    # 100 leading zeros inside \u{000...073} == 's' -> decodes to sk_test_secret_100z!
    many_zeros = r"\u{" + ("0" * 100) + "73}k_test_secret_100z"
    out = redact_secrets(f"err: {many_zeros}")
    assert out == f"err: {REDACTED}"
    assert "secret_100z" not in out

    # Also test > 64 zeros inside Bearer scheme escape.
    many_zeros_bearer = r"hdr=Beare\u{" + ("0" * 100) + "72} eyJhbGciOiJIUzI1NiJ9.a.b"
    out_b = redact_secrets(many_zeros_bearer)
    assert "eyJhbGci" not in out_b
    assert REDACTED in out_b


def test_redactor_handles_printable_ascii_symbols_hash_bang_at_dollar() -> None:
    secret = _synth_live_secret("a#b!c@d$e^f_tail!")
    out = redact_secrets(f"failed with {secret} on checkout")
    assert out == f"failed with {REDACTED} on checkout"
    for frag in ("a#b", "!c@", "$e^f", "tail"):
        assert frag not in out

    whsec = "whsec_x#1!2@3$4_end$"
    out_wh = redact_secrets(f"secret={whsec}")
    assert out_wh == f"secret={REDACTED}"
    assert "end$" not in out_wh

    # Explicit printable secret with trailing symbols.
    explicit = "whsec_custom#secret!@$"
    assert validate_webhook_secret(explicit) == explicit
    assert validate_api_secret(secret) == KeyEnvironment.LIVE


def test_redactor_handles_hmac_bearer_basic_separators_and_mixed_case_base64() -> None:
    # HMAC-SHA256 with space, +, \t, %09, and mixed-case Base64 signature.
    sig = "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    for sep in (" ", "+", "\t", "%09"):
        sample = f"HMAC-SHA256{sep}pk_test_key:{sig}"
        redacted = redact_secrets(sample)
        assert "pk_test_key" not in redacted
        assert "AS+pbf8" not in redacted
        assert REDACTED in redacted
        # Idempotent on re-redaction.
        assert redact_secrets(redacted) == redacted

    # Bearer token with space, +, \t, %09.
    bearer_tok = "eyJhbGciOiJIUzI1NiJ9.AbCdEf123456.ZyXwVu987654"
    for sep in (" ", "+", "\t", "%09"):
        sample = f"hdr=Bearer{sep}{bearer_tok}"
        redacted = redact_secrets(sample)
        assert "eyJhbGci" not in redacted
        assert "ZyXwVu" not in redacted
        assert REDACTED in redacted

    # Basic mixed-case Base64 credential with space, +, \t, %09.
    for b64 in ("dXNlcjpwYXNz", "YWJj", "AbCdEf12=="):
        for sep in (" ", "+", "\t", "%09"):
            sample = f"hdr=Basic{sep}{b64}"
            redacted = redact_secrets(sample)
            assert b64 not in redacted
            assert REDACTED in redacted

    # Normal English prose and masked key placeholders are preserved cleanly.
    assert redact_secrets("Basic setup for pk_test_**** works.") == "Basic setup for pk_test_**** works."
    assert mask_key("pk_test_demo12345") == "pk_test_****"


def test_redactor_handles_unbounded_v1_hex_signatures() -> None:
    for hex_len in (16, 64, 128, 256, 600):
        hex_sig = "a1b2c3d4" * (hex_len // 8)
        sample = f"t=1700000000,v1={hex_sig}"
        redacted = redact_secrets(sample)
        assert hex_sig not in redacted
        assert redacted == f"t=1700000000,v1={REDACTED}"


def test_redact_and_truncate_never_splits_redacted_marker() -> None:
    text = "prefix " + _synth_live_secret("secret_value_12345") + " suffix_text_here"
    full = redact_secrets(text)
    assert full == f"prefix {REDACTED} suffix_text_here"

    for max_len in range(0, len(full) + 5):
        truncated = redact_and_truncate(text, max_len)
        assert len(truncated) <= max_len
        assert "secret_value" not in truncated
        # Check no partial "[REDACT..." fragment exists.
        cleaned = truncated.replace(REDACTED, "")
        assert "[RED" not in cleaned
        assert "ACTED]" not in cleaned


def test_redactor_linear_time_on_large_adversarial_input() -> None:
    chunk = "HMAC-SHA256+pk_test_k:AbCdEf1234== v1=" + ("f" * 120) + " benign "
    large = chunk * 400
    t0 = time.monotonic()
    out = redact_secrets(large)
    elapsed = time.monotonic() - t0
    assert elapsed < 2.0
    assert "pk_test_k" not in out
    assert "f" * 16 not in out


def test_credential_classification_rejects_wgt_and_env_mismatch() -> None:
    meta_pay_test = validate_credential_pair("pk_test_abc", "sk_test_xyz")
    assert meta_pay_test.role == KeyRole.PAYMENT
    assert meta_pay_test.environment == KeyEnvironment.SANDBOX

    meta_payout_live = validate_credential_pair(_synth_live_key("rk", "abc"), _synth_live_secret("xyz"))
    assert meta_payout_live.role == KeyRole.PAYOUT
    assert meta_payout_live.environment == KeyEnvironment.LIVE

    # Widget keys MUST be rejected.
    with pytest.raises(ValueError, match="Widget keys"):
        classify_api_key("wgt_public_12345")

    # Environment mismatch MUST be rejected.
    with pytest.raises(ValueError, match="environments must match"):
        validate_credential_pair(_synth_live_key("pk", "abc"), "sk_test_xyz")
    with pytest.raises(ValueError, match="environments must match"):
        validate_credential_pair("pk_test_abc", _synth_live_secret("xyz"))

    # Uppercase prefix MUST be rejected.
    with pytest.raises(ValueError):
        classify_api_key("PK_TEST_abc")


def test_route_vs_role_and_env_validation_raw_and_percent_decoded_lowercase() -> None:
    pk_test = validate_credential_pair("pk_test_key", "sk_test_secret")
    pk_live = validate_credential_pair(_synth_live_key("pk", "key"), _synth_live_secret("secret"))
    rk_test = validate_credential_pair("rk_test_key", "sk_test_secret")
    rk_live = validate_credential_pair(_synth_live_key("rk", "key"), _synth_live_secret("secret"))

    # /v1/time must ALWAYS be unsigned (raw, uppercase, or percent-decoded).
    for time_path in ("/v1/time", "/V1/TIME", "/v1/%74ime", "/v1/%2574ime"):
        for meta in (pk_test, pk_live, rk_test, rk_live):
            with pytest.raises(ValueError, match="unsigned"):
                validate_key_for_route(meta, time_path)
        with pytest.raises(ValueError, match="unsigned"):
            sign_request("pk_test_key", "sk_test_secret", 1700000000, "GET", time_path)

    # /v1/balances and /v1/withdrawals* require rk_*.
    for payout_path in (
        "/v1/balances",
        "/V1/BALANCES",
        "/v1/%62alances",
        "/v1/%2562alances",
        "/v1/withdrawals",
        "/v1/withdrawals/wdr_1",
        "/V1/%77ithdrawals/wdr_1",
    ):
        validate_key_for_route(rk_test, payout_path)
        validate_key_for_route(rk_live, payout_path)
        with pytest.raises(ValueError, match="Payout key"):
            validate_key_for_route(pk_test, payout_path)
        with pytest.raises(ValueError, match="Payout key"):
            validate_key_for_route(pk_live, payout_path)

    # /v1/invoices*, /v1/payment-channels*, /v1/refunds* require pk_*.
    for payment_path in (
        "/v1/invoices",
        "/V1/INVOICES/inv_1",
        "/v1/%69nvoices",
        "/v1/payment-channels",
        "/v1/%70ayment-channels/pch_1",
        "/v1/payment-channel-deposits",
        "/v1/refunds",
        "/V1/%72efunds/wdr_1",
    ):
        validate_key_for_route(pk_test, payment_path)
        validate_key_for_route(pk_live, payment_path)
        with pytest.raises(ValueError, match="Payment key"):
            validate_key_for_route(rk_test, payment_path)
        with pytest.raises(ValueError, match="Payment key"):
            validate_key_for_route(rk_live, payment_path)

    # /v1/sandbox/* requires *_test_* AND matching role.
    for sb_pay in (
        "/v1/sandbox/invoices/inv_1/simulate-payment",
        "/V1/SANDBOX/invoices/inv_1/simulate-payment",
        "/v1/%73andbox/refunds/wdr_1/simulate",
        "/v1/sandbox/payment-channels/pch_1/simulate-deposit",
    ):
        validate_key_for_route(pk_test, sb_pay)
        with pytest.raises(ValueError, match="Sandbox"):
            validate_key_for_route(pk_live, sb_pay)
        with pytest.raises(ValueError, match="Payment key"):
            validate_key_for_route(rk_test, sb_pay)

    for sb_wdr in (
        "/v1/sandbox/withdrawals/wdr_1/simulate-completion",
        "/v1/%73andbox/withdrawals/wdr_1/simulate-completion",
    ):
        validate_key_for_route(rk_test, sb_wdr)
        with pytest.raises(ValueError, match="Sandbox"):
            validate_key_for_route(rk_live, sb_wdr)
        with pytest.raises(ValueError, match="Payout key"):
            validate_key_for_route(pk_test, sb_wdr)
