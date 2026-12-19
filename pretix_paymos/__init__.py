"""Paymos Crypto Payments plugin for pretix (``pretix-paymos``).

Keeps package import strictly pure-Python and Django-apps-safe so Django/pretix
startup NEVER hits ``AppRegistryNotReady`` when importing ``pretix_paymos`` to
load ``PretixPluginMeta``. Django/pretix model-dependent classes
(``PaymosPaymentProvider``, ``PaymentException``, ``PaymosWebhookView``,
``paymos_webhook_view``, ``process_webhook_event``) are exposed lazily via
PEP 562 ``__getattr__``.
"""

from __future__ import annotations

from typing import Any

from ._version import __version__
from .apps import PluginApp, PretixPluginMeta
from .catalog import (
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
    PAYMENT_CHANNEL_NETWORKS,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    SUPPORTED_CURRENCY_MINOR_UNITS,
    USER_AGENT,
    WEBHOOK_EVENTS,
    WEBHOOK_SIGNATURE_HEADER,
    WITHDRAWAL_NETWORKS,
    InvoiceStatus,
)
from .checkout_url import (
    build_hosted_checkout_url,
    is_valid_hosted_checkout_url,
    validate_api_base_url,
    validate_api_path,
    validate_hosted_checkout_url,
    validate_invoice_id,
    validate_prefixed_invoice_id,
)
from .client import (
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosTimeoutError,
    build_invoice_payload,
    format_amount_for_currency,
)
from .problem_details import (
    FieldError,
    ProblemDetails,
    build_problem_details,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response_headers,
)
from .redactor import (
    REDACTED,
    KeyEnvironment,
    KeyMetadata,
    KeyRole,
    classify_api_key,
    mask_key,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    validate_api_secret,
    validate_credential_pair,
    validate_webhook_secret,
)
from .signing import (
    SignedRequest,
    build_string_to_sign,
    canonicalize_query,
    sha256_body_hash,
    sign_request,
    validate_key_for_route,
)
from .webhooks import (
    EventDeduplicator,
    ParsedWebhookHeader,
    WebhookPayloadError,
    WebhookVerificationError,
    WebhookVerificationResult,
    build_webhook_signature_header,
    parse_webhook_event,
    parse_webhook_signature_header,
    sign_webhook_payload,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

_LAZY_EXPORTS: dict[str, tuple[str, str]] = {
    "PaymentException": (".payment", "PaymentException"),
    "PaymosPaymentProvider": (".payment", "PaymosPaymentProvider"),
    "PaymosWebhookView": (".views", "PaymosWebhookView"),
    "paymos_webhook_view": (".views", "paymos_webhook_view"),
    "process_webhook_event": (".views", "process_webhook_event"),
}


def __getattr__(name: str) -> Any:
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    import importlib

    module = importlib.import_module(target[0], __name__)
    value = getattr(module, target[1])
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(__all__))


__all__ = (
    "__version__",
    "API_BASE_URL",
    "CHECKOUT_HOSTS",
    "CRYPTO_CURRENCIES",
    "CRYPTO_MINOR_UNITS",
    "DEPOSIT_NETWORKS",
    "DEPOSIT_ONLY_NETWORKS",
    "FIAT_CURRENCIES",
    "FIAT_MINOR_UNITS",
    "GOLD_BACKED_ASSETS",
    "INVOICE_CREATE_ALLOWED_FIELDS",
    "INVOICE_STATUSES",
    "PAYMENT_CHANNEL_NETWORKS",
    "REDACTED",
    "STABLECOINS",
    "SUPPORTED_CURRENCIES",
    "SUPPORTED_CURRENCY_MINOR_UNITS",
    "USER_AGENT",
    "WEBHOOK_EVENTS",
    "WEBHOOK_SIGNATURE_HEADER",
    "WITHDRAWAL_NETWORKS",
    "EventDeduplicator",
    "FieldError",
    "InvoiceStatus",
    "KeyEnvironment",
    "KeyMetadata",
    "KeyRole",
    "ParsedWebhookHeader",
    "PaymentException",
    "PaymosApiError",
    "PaymosClient",
    "PaymosConfigurationError",
    "PaymosError",
    "PaymosPaymentProvider",
    "PaymosRedirectError",
    "PaymosResponseTooLargeError",
    "PaymosTimeoutError",
    "PaymosWebhookView",
    "PluginApp",
    "PretixPluginMeta",
    "ProblemDetails",
    "SignedRequest",
    "WebhookPayloadError",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "build_hosted_checkout_url",
    "build_invoice_payload",
    "build_problem_details",
    "build_string_to_sign",
    "build_webhook_signature_header",
    "canonicalize_query",
    "classify_api_key",
    "format_amount_for_currency",
    "is_valid_hosted_checkout_url",
    "mask_key",
    "parse_problem_details",
    "parse_problem_details_or_fallback",
    "parse_webhook_event",
    "parse_webhook_signature_header",
    "paymos_webhook_view",
    "problem_response_headers",
    "process_webhook_event",
    "redact_and_truncate",
    "redact_secrets",
    "sanitize_for_display",
    "sha256_body_hash",
    "sign_request",
    "sign_webhook_payload",
    "validate_api_base_url",
    "validate_api_path",
    "validate_api_secret",
    "validate_credential_pair",
    "validate_hosted_checkout_url",
    "validate_invoice_id",
    "validate_key_for_route",
    "validate_prefixed_invoice_id",
    "validate_webhook_secret",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
)
