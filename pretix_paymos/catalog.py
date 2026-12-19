"""Canonical Paymos Merchant API constants, assets, networks, currencies, and event types.

Maintains zero-drift alignment with the Paymos Merchant API v1 contract:
- Single shared API host (``https://api.paymos.io``) for both Production and Sandbox
- 4 stablecoins (``USDT``, ``USDC``, ``USD1``, ``DAI``; 2 invoice decimals) kept
  strictly separate from gold-backed ``XAUT`` (6 invoice decimals)
- 13 mainnet invoice deposit networks and 11 withdrawal / Payment Channel networks
  (``NEAR`` and ``SUI`` are deposit-only)
- 45 ISO 4217 fiat invoicing currencies with exact minor units
- 9 canonical ``InvoiceStatus`` values and 18 canonical webhook event types
"""

from __future__ import annotations

from collections.abc import Mapping
from enum import Enum
from types import MappingProxyType
from typing import Any

from ._version import __version__

__all__ = (
    "API_BASE_URL",
    "AUTHORIZATION_HEADER",
    "AUTHORIZATION_SCHEME",
    "AUTHORIZATION_SCHEME_PREFIX",
    "CHECKOUT_HOSTS",
    "CHECKOUT_INVOICE_PREFIX",
    "CRYPTO_CURRENCIES",
    "CRYPTO_MINOR_UNITS",
    "DEFAULT_MAX_RESPONSE_BYTES",
    "DEFAULT_MAX_WEBHOOK_BODY_BYTES",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_WEBHOOK_TOLERANCE_SECONDS",
    "DEPOSIT_NETWORKS",
    "DEPOSIT_ONLY_NETWORKS",
    "ERROR_CODES_DOCS_URL",
    "FIAT_CURRENCIES",
    "FIAT_MINOR_UNITS",
    "GOLD_BACKED_ASSETS",
    "HTTP_ERROR_CATEGORIES",
    "HTTP_STATUS_TITLES",
    "INVOICE_CREATE_ALLOWED_FIELDS",
    "INVOICE_STATUSES",
    "INVOICE_WEBHOOK_EVENTS",
    "MAX_UNIX_TIMESTAMP",
    "MAX_WEBHOOK_TOLERANCE_SECONDS",
    "MIN_WEBHOOK_TOLERANCE_SECONDS",
    "PAYMENT_CHANNEL_NETWORKS",
    "PAYMENT_CHANNEL_WEBHOOK_EVENTS",
    "PAY_INVOICE_PREFIX",
    "PLUGIN_VERSION",
    "PROBLEM_CONTENT_TYPE",
    "PROBLEM_TYPE_PREFIX",
    "REFUND_MODES",
    "REQUEST_TIMESTAMP_HEADER",
    "STABLECOINS",
    "SUPPORTED_CURRENCIES",
    "SUPPORTED_CURRENCY_MINOR_UNITS",
    "USER_AGENT",
    "WEBHOOK_EVENTS",
    "WEBHOOK_SIGNATURE_HEADER",
    "WITHDRAWAL_NETWORKS",
    "WITHDRAWAL_WEBHOOK_EVENTS",
    "InvoiceStatus",
    "currency_minor_units",
    "http_error_category",
    "is_crypto_currency",
    "is_deposit_network",
    "is_fiat_currency",
    "is_gold_backed_asset",
    "is_invoice_status",
    "is_payment_channel_network",
    "is_stablecoin",
    "is_supported_currency",
    "is_webhook_event",
    "is_withdrawal_network",
)

PLUGIN_VERSION = __version__
USER_AGENT = f"paymos-pretix/{PLUGIN_VERSION}"

# Single API host shared by BOTH Production (pk_live_*/rk_live_*) and
# Sandbox (pk_test_*/rk_test_*).
API_BASE_URL = "https://api.paymos.io"

CHECKOUT_HOSTS: tuple[str, ...] = ("checkout.paymos.io", "pay.paymos.io")
CHECKOUT_INVOICE_PREFIX = "https://checkout.paymos.io/invoice/"
PAY_INVOICE_PREFIX = "https://pay.paymos.io/i/"

AUTHORIZATION_HEADER = "Authorization"
AUTHORIZATION_SCHEME = "HMAC-SHA256"
AUTHORIZATION_SCHEME_PREFIX = "HMAC-SHA256 "
REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"
WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"

PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8"
ERROR_CODES_DOCS_URL = "https://paymos.io/docs/errors/codes"
PROBLEM_TYPE_PREFIX = f"{ERROR_CODES_DOCS_URL}#"

DEFAULT_TIMEOUT_SECONDS = 30.0
DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_MAX_WEBHOOK_BODY_BYTES = 1024 * 1024  # 1 MiB

DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300
MIN_WEBHOOK_TOLERANCE_SECONDS = 0
MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400
MAX_UNIX_TIMESTAMP = 999_999_999_999

# Strict 8-field allowlist for POST /v1/invoices.
INVOICE_CREATE_ALLOWED_FIELDS: frozenset[str] = frozenset(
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

REFUND_MODES: tuple[str, ...] = ("full", "overpayment")

# 4 supported stablecoins (2 invoice decimal places).
STABLECOINS: tuple[str, ...] = ("USDT", "USDC", "USD1", "DAI")

# 1 supported gold-backed asset (6 invoice decimal places; strictly separate from stablecoins).
GOLD_BACKED_ASSETS: tuple[str, ...] = ("XAUT",)

# All 5 supported crypto assets (4 stablecoins + 1 gold-backed asset).
CRYPTO_CURRENCIES: tuple[str, ...] = STABLECOINS + GOLD_BACKED_ASSETS

CRYPTO_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        "USDT": 2,
        "USDC": 2,
        "USD1": 2,
        "DAI": 2,
        "XAUT": 6,
    }
)

# Canonical 45 ISO 4217 fiat invoicing currencies mapped to exact minor units:
# - 4 zero-decimal currencies: JPY, KRW, VND, CLP
# - 2 three-decimal currencies: BHD, KWD
# - 39 two-decimal currencies
FIAT_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {
        # 0 decimals (4)
        "JPY": 0,
        "KRW": 0,
        "VND": 0,
        "CLP": 0,
        # 3 decimals (2)
        "BHD": 3,
        "KWD": 3,
        # 2 decimals (39)
        "USD": 2,
        "EUR": 2,
        "GBP": 2,
        "CHF": 2,
        "CAD": 2,
        "AUD": 2,
        "NZD": 2,
        "PLN": 2,
        "CZK": 2,
        "DKK": 2,
        "SEK": 2,
        "NOK": 2,
        "HUF": 2,
        "RUB": 2,
        "UAH": 2,
        "GEL": 2,
        "CNY": 2,
        "HKD": 2,
        "INR": 2,
        "IDR": 2,
        "MYR": 2,
        "PHP": 2,
        "THB": 2,
        "PKR": 2,
        "SGD": 2,
        "BRL": 2,
        "MXN": 2,
        "ARS": 2,
        "TRY": 2,
        "AED": 2,
        "ILS": 2,
        "NGN": 2,
        "ZAR": 2,
        "BDT": 2,
        "BMD": 2,
        "LKR": 2,
        "MMK": 2,
        "SAR": 2,
        "TWD": 2,
    }
)

FIAT_CURRENCIES: tuple[str, ...] = tuple(FIAT_MINOR_UNITS.keys())

SUPPORTED_CURRENCY_MINOR_UNITS: Mapping[str, int] = MappingProxyType(
    {**FIAT_MINOR_UNITS, **CRYPTO_MINOR_UNITS}
)
SUPPORTED_CURRENCIES: tuple[str, ...] = FIAT_CURRENCIES + CRYPTO_CURRENCIES

# 13 mainnet invoice deposit networks.
DEPOSIT_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "NEAR",
    "SUI",
    "PLASMA",
)

# 11 mainnet withdrawal and Payment Channel networks (NEAR and SUI are deposit-only).
WITHDRAWAL_NETWORKS: tuple[str, ...] = (
    "TRC20",
    "ERC20",
    "BEP20",
    "POLYGON",
    "ARBITRUM",
    "OPTIMISM",
    "BASE",
    "TON",
    "AVAX",
    "SOL",
    "PLASMA",
)
PAYMENT_CHANNEL_NETWORKS: tuple[str, ...] = WITHDRAWAL_NETWORKS
DEPOSIT_ONLY_NETWORKS: tuple[str, ...] = ("NEAR", "SUI")


class InvoiceStatus(str, Enum):
    """Canonical 9 Paymos invoice lifecycle statuses."""

    AWAITING_CLIENT = "awaiting_client"
    AWAITING_PAYMENT = "awaiting_payment"
    CONFIRMING = "confirming"
    UNDERPAID_WAITING = "underpaid_waiting"
    PAID = "paid"
    PAID_OVER = "paid_over"
    UNDERPAID = "underpaid"
    EXPIRED = "expired"
    CANCELLED = "cancelled"


INVOICE_STATUSES: tuple[str, ...] = tuple(item.value for item in InvoiceStatus)

# Canonical 18 Paymos webhook event types:
# 9 invoice + 3 payment channel + 6 withdrawal (refunds deliver via withdrawal.* with type="refund").
INVOICE_WEBHOOK_EVENTS: tuple[str, ...] = (
    "invoice.awaiting_payment",
    "invoice.confirming",
    "invoice.underpaid_waiting",
    "invoice.paid",
    "invoice.paid_over",
    "invoice.underpaid",
    "invoice.expired",
    "invoice.cancelled",
    "invoice.paid_late",
)

PAYMENT_CHANNEL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "payment_channel.deposit.confirming",
    "payment_channel.deposit.confirmed",
    "payment_channel.deposit.reorged",
)

WITHDRAWAL_WEBHOOK_EVENTS: tuple[str, ...] = (
    "withdrawal.created",
    "withdrawal.processing",
    "withdrawal.completed",
    "withdrawal.failed",
    "withdrawal.cancelled",
    "withdrawal.completion_rewound",
)

WEBHOOK_EVENTS: tuple[str, ...] = (
    INVOICE_WEBHOOK_EVENTS + PAYMENT_CHANNEL_WEBHOOK_EVENTS + WITHDRAWAL_WEBHOOK_EVENTS
)

HTTP_ERROR_CATEGORIES: Mapping[int, str] = MappingProxyType(
    {
        400: "validation",
        401: "authentication",
        403: "permission",
        404: "not_found",
        409: "conflict",
        410: "gone",
        429: "rate_limit",
        500: "server",
        503: "unavailable",
    }
)

HTTP_STATUS_TITLES: Mapping[int, str] = MappingProxyType(
    {
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        409: "Conflict",
        410: "Gone",
        413: "Payload Too Large",
        415: "Unsupported Media Type",
        422: "Unprocessable Content",
        429: "Too Many Requests",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
        504: "Gateway Timeout",
    }
)

_STABLECOIN_SET = frozenset(STABLECOINS)
_GOLD_BACKED_SET = frozenset(GOLD_BACKED_ASSETS)
_CRYPTO_SET = frozenset(CRYPTO_CURRENCIES)
_FIAT_SET = frozenset(FIAT_CURRENCIES)
_DEPOSIT_NETWORK_SET = frozenset(DEPOSIT_NETWORKS)
_WITHDRAWAL_NETWORK_SET = frozenset(WITHDRAWAL_NETWORKS)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_WEBHOOK_EVENT_SET = frozenset(WEBHOOK_EVENTS)


def is_stablecoin(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 4 Paymos stablecoins (never ``XAUT``)."""
    return isinstance(currency, str) and currency in _STABLECOIN_SET


def is_gold_backed_asset(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is Paymos's gold-backed asset (``XAUT``)."""
    return isinstance(currency, str) and currency in _GOLD_BACKED_SET


def is_crypto_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 5 supported crypto assets."""
    return isinstance(currency, str) and currency in _CRYPTO_SET


def is_fiat_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is one of the 45 supported ISO 4217 fiat codes."""
    return isinstance(currency, str) and currency in _FIAT_SET


def is_supported_currency(currency: Any) -> bool:
    """Return ``True`` iff ``currency`` is in Paymos's 50-currency allowlist."""
    return isinstance(currency, str) and currency in SUPPORTED_CURRENCY_MINOR_UNITS


def currency_minor_units(currency: Any) -> int | None:
    """Return exact invoice decimal places for ``currency``, or ``None`` if unsupported."""
    if not isinstance(currency, str):
        return None
    return SUPPORTED_CURRENCY_MINOR_UNITS.get(currency)


def is_deposit_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 13 invoice deposit networks."""
    return isinstance(network, str) and network in _DEPOSIT_NETWORK_SET


def is_withdrawal_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 11 withdrawal networks."""
    return isinstance(network, str) and network in _WITHDRAWAL_NETWORK_SET


def is_payment_channel_network(network: Any) -> bool:
    """Return ``True`` iff ``network`` is one of the 11 Payment Channel networks."""
    return is_withdrawal_network(network)


def is_invoice_status(status: Any) -> bool:
    """Return ``True`` iff ``status`` is one of the 9 canonical ``InvoiceStatus`` values."""
    return isinstance(status, str) and status in _INVOICE_STATUS_SET


def is_webhook_event(event_type: Any) -> bool:
    """Return ``True`` iff ``event_type`` is one of the 18 canonical webhook event types."""
    return isinstance(event_type, str) and event_type in _WEBHOOK_EVENT_SET


def http_error_category(status_code: int) -> str | None:
    """Return canonical Paymos contract error category for ``status_code``, or ``None``."""
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        return None
    return HTTP_ERROR_CATEGORIES.get(status_code)
