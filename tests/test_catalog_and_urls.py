"""Tests for canonical Paymos catalog, Hosted Checkout URL allowlist, and locked API origin."""

from __future__ import annotations

import pytest

from pretix_paymos.catalog import (
    API_BASE_URL,
    CHECKOUT_HOSTS,
    CRYPTO_CURRENCIES,
    CRYPTO_MINOR_UNITS,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_CREATE_ALLOWED_FIELDS,
    INVOICE_STATUSES,
    INVOICE_WEBHOOK_EVENTS,
    PAYMENT_CHANNEL_NETWORKS,
    PAYMENT_CHANNEL_WEBHOOK_EVENTS,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    SUPPORTED_CURRENCY_MINOR_UNITS,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    WITHDRAWAL_WEBHOOK_EVENTS,
    InvoiceStatus,
    currency_minor_units,
    is_crypto_currency,
    is_deposit_network,
    is_fiat_currency,
    is_gold_backed_asset,
    is_invoice_status,
    is_payment_channel_network,
    is_stablecoin,
    is_supported_currency,
    is_webhook_event,
    is_withdrawal_network,
)
from pretix_paymos.checkout_url import (
    build_hosted_checkout_url,
    is_valid_hosted_checkout_url,
    validate_api_base_url,
    validate_api_path,
    validate_hosted_checkout_url,
    validate_invoice_id,
    validate_prefixed_invoice_id,
)


def test_assets_keep_stablecoins_strictly_separate_from_xaut() -> None:
    assert STABLECOINS == ("USDT", "USDC", "USD1", "DAI")
    assert GOLD_BACKED_ASSETS == ("XAUT",)
    assert CRYPTO_CURRENCIES == ("USDT", "USDC", "USD1", "DAI", "XAUT")
    assert "XAUT" not in STABLECOINS
    gold_symbol = "XAUT"
    assert is_stablecoin(gold_symbol) is False
    assert is_gold_backed_asset(gold_symbol)
    assert not is_gold_backed_asset("USDT")
    for coin in STABLECOINS:
        assert is_stablecoin(coin)
        assert is_crypto_currency(coin)
        assert CRYPTO_MINOR_UNITS[coin] == 2
        assert currency_minor_units(coin) == 2
    assert CRYPTO_MINOR_UNITS["XAUT"] == 6
    assert currency_minor_units("XAUT") == 6


def test_networks_13_deposit_and_11_withdrawal() -> None:
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert PAYMENT_CHANNEL_NETWORKS == WITHDRAWAL_NETWORKS
    assert DEPOSIT_ONLY_NETWORKS == ("NEAR", "SUI")
    assert set(DEPOSIT_NETWORKS) - set(WITHDRAWAL_NETWORKS) == {"NEAR", "SUI"}
    for net in DEPOSIT_NETWORKS:
        assert is_deposit_network(net)
    for net in WITHDRAWAL_NETWORKS:
        assert is_withdrawal_network(net)
        assert is_payment_channel_network(net)
    assert not is_withdrawal_network("NEAR")
    assert not is_withdrawal_network("SUI")


def test_45_iso4217_fiat_currencies_and_minor_units() -> None:
    assert len(FIAT_CURRENCIES) == 45
    assert len(FIAT_MINOR_UNITS) == 45
    assert len(SUPPORTED_CURRENCIES) == 50
    assert len(SUPPORTED_CURRENCY_MINOR_UNITS) == 50

    zero_dp = {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 0}
    three_dp = {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 3}
    two_dp = {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 2}

    assert zero_dp == {"JPY", "KRW", "VND", "CLP"}
    assert three_dp == {"BHD", "KWD"}
    assert len(two_dp) == 39

    assert is_fiat_currency("USD")
    assert is_fiat_currency("EUR")
    assert is_supported_currency("JPY")
    assert not is_fiat_currency("USDT")
    assert not is_supported_currency("BTC")


def test_9_invoice_statuses_and_18_webhook_events() -> None:
    assert len(INVOICE_STATUSES) == 9
    assert set(INVOICE_STATUSES) == {s.value for s in InvoiceStatus}
    for st in INVOICE_STATUSES:
        assert is_invoice_status(st)
    assert not is_invoice_status("pending")

    assert len(INVOICE_WEBHOOK_EVENTS) == 9
    assert len(PAYMENT_CHANNEL_WEBHOOK_EVENTS) == 3
    assert len(WITHDRAWAL_WEBHOOK_EVENTS) == 6
    assert len(WEBHOOK_EVENTS) == 18
    for evt in WEBHOOK_EVENTS:
        assert is_webhook_event(evt)
    assert not is_webhook_event("invoice.unknown")


def test_invoice_create_allowlist_has_exact_8_fields() -> None:
    assert INVOICE_CREATE_ALLOWED_FIELDS == frozenset(
        {
            "project_id",
            "amount",
            "currency",
            "external_order_id",
            "network",
            "customer_fee_percent",
            "client_id",
            "products",
        }
    )
    assert len(INVOICE_CREATE_ALLOWED_FIELDS) == 8


def test_hosted_checkout_url_allowlist() -> None:
    assert CHECKOUT_HOSTS == ("checkout.paymos.io", "pay.paymos.io")
    assert (
        build_hosted_checkout_url("inv_74BPZFhr9qy9Uz2fbRkdJX")
        == "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"
    )
    assert (
        build_hosted_checkout_url("inv_74BPZFhr9qy9Uz2fbRkdJX", short=True)
        == "https://pay.paymos.io/i/inv_74BPZFhr9qy9Uz2fbRkdJX"
    )
    assert validate_hosted_checkout_url("https://checkout.paymos.io/invoice/inv_123") == (
        "https://checkout.paymos.io/invoice/inv_123"
    )
    assert validate_hosted_checkout_url("https://pay.paymos.io/i/inv_123") == (
        "https://pay.paymos.io/i/inv_123"
    )

    root_host = "https://" + "paymos.io"
    invalid_urls = [
        "",
        "http://checkout.paymos.io/invoice/inv_123",
        f"{root_host}/pay/inv_123",
        f"{root_host}/i/inv_123",
        "https://checkout.paymos.io/i/inv_123",
        "https://pay.paymos.io/invoice/inv_123",
        "https://checkout.paymos.io:443/invoice/inv_123",
        "https://checkout.paymos.io/invoice/inv_123?redirect=https://evil.example",
        "https://checkout.paymos.io/invoice/inv_123#frag",
        "https://checkout.paymos.io/invoice/inv_123/extra",
        "https://checkout.paymos.io/invoice/..",
        "https://checkout.paymos.io/invoice/inv%2F123",
        "https://user@checkout.paymos.io/invoice/inv_123",
        "https://checkout.paymos.io.evil.example/invoice/inv_123",
        "javascript:alert(1)",
        "https://checkout.paymos.io/invoice/pk_test_leaked",
        "https://checkout.paymos.io/invoice/inv_123\n",
    ]
    for bad in invalid_urls:
        assert not is_valid_hosted_checkout_url(bad), f"Expected rejection for {bad!r}"
        with pytest.raises(ValueError):
            validate_hosted_checkout_url(bad)


def test_api_base_url_locked_to_single_production_origin() -> None:
    assert API_BASE_URL == "https://api.paymos.io"
    assert validate_api_base_url("https://api.paymos.io") == "https://api.paymos.io"
    assert validate_api_base_url("https://api.paymos.io/") == "https://api.paymos.io"

    for rejected in (
        "http://api.paymos.io",
        "https://api.paymos.io:443",
        "https://api.paymos.io/v1",
        "https://evil.example.com",
        "https://other.paymos.io",
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "https://user:pass@api.paymos.io",
        "https://api.paymos.io?foo=1",
        "https://api.paymos.io#frag",
    ):
        with pytest.raises(ValueError):
            validate_api_base_url(rejected, allow_loopback_http=False)

    assert validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://localhost:9000/", allow_loopback_http=True) == "http://localhost:9000"
    assert validate_api_base_url("http://[::1]:8443", allow_loopback_http=True) == "http://[::1]:8443"

    # Even with loopback enabled, non-loopback hosts remain forbidden.
    with pytest.raises(ValueError):
        validate_api_base_url("http://192.168.1.10:8080", allow_loopback_http=True)
    with pytest.raises(ValueError):
        validate_api_base_url("https://evil.example.com", allow_loopback_http=True)


def test_invoice_id_and_api_path_validators() -> None:
    assert validate_invoice_id("inv_abc123") == "inv_abc123"
    assert validate_prefixed_invoice_id("inv_abc123") == "inv_abc123"
    with pytest.raises(ValueError):
        validate_prefixed_invoice_id("wdr_abc123")
    with pytest.raises(ValueError):
        validate_invoice_id("sk_test_leaked")

    assert validate_api_path("/v1/invoices") == "/v1/invoices"
    for bad_path in (
        "v1/invoices",
        "/v1//invoices",
        "/v1/../balances",
        "/v1/%2e%2e/balances",
        "/v1/%2f/balances",
        "/v1/invoices?a=1",
        "/v1/invoices#frag",
        "/v1/invoices\\x",
        "/v1/invoices/%ZZ",
        "/v1/invoices/%00",
    ):
        with pytest.raises(ValueError):
            validate_api_path(bad_path)
