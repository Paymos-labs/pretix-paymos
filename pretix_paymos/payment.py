"""pretix ``BasePaymentProvider`` implementation for Paymos Crypto Payments.

Supports both full Django/pretix runtime environments (``pretix>=2024.1.0``)
and zero-dependency standalone Python execution for unit tests.
"""

from __future__ import annotations

import html
import logging
from collections import OrderedDict
from collections.abc import Callable, Mapping
from decimal import Decimal, InvalidOperation
from typing import Any

from .catalog import (
    API_BASE_URL,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    GOLD_BACKED_ASSETS,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    STABLECOINS,
    is_crypto_currency,
    is_supported_currency,
)
from .checkout_url import (
    is_valid_hosted_checkout_url,
    validate_hosted_checkout_url,
    validate_invoice_id,
    validate_prefixed_invoice_id,
)
from .client import (
    HttpTransport,
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    format_amount_for_currency,
)
from .redactor import (
    KeyEnvironment,
    KeyRole,
    classify_api_key,
    contains_control_char,
    redact_secrets,
    sanitize_for_display,
    validate_credential_pair,
    validate_webhook_secret,
)

try:  # pragma: no cover - active inside real Django / pretix deployments
    from django import forms as _django_forms
    from django.core.exceptions import ValidationError as _ValidationError
    from django.utils.safestring import mark_safe as _mark_safe
    from django.utils.translation import gettext_lazy as _gettext_lazy
    from pretix.base.forms import SecretKeySettingsField as _SecretKeySettingsField
    from pretix.base.models import OrderPayment as _PretixOrderPayment
    from pretix.base.models import OrderRefund as _PretixOrderRefund
    from pretix.base.payment import BasePaymentProvider as _PretixBasePaymentProvider
    from pretix.base.payment import PaymentException as _PretixPaymentException

    try:
        from pretix.base.forms import SECRET_REDACTED as _SECRET_REDACTED
    except ImportError:
        _SECRET_REDACTED = "********"

    try:
        from pretix.base.views.redirect import safelink as _pretix_safelink
    except ImportError:
        _pretix_safelink = None

    HAS_PRETIX = True
except ImportError:
    HAS_PRETIX = False
    _SECRET_REDACTED = "********"
    _pretix_safelink = None

    def _gettext_lazy(text: str) -> str:
        return text

    def _mark_safe(text: str) -> str:
        return text

    class _ValidationError(ValueError):  # type: ignore[no-redef]
        """Fallback ValidationError used when Django is not installed."""

    class _PretixPaymentException(Exception):
        """Fallback PaymentException used when pretix is not installed."""

    class _FallbackPasswordInput:
        def __init__(self, *, render_value: bool = False, attrs: dict[str, Any] | None = None) -> None:
            self.render_value = render_value
            self.attrs = dict(attrs or {})

    class _FallbackField:
        def __init__(
            self,
            *,
            label: str = "",
            help_text: str = "",
            required: bool = True,
            initial: Any = None,
            widget: Any = None,
        ) -> None:
            self.label = label
            self.help_text = help_text
            self.required = required
            self.initial = initial
            self.widget = widget

    class _FallbackCharField(_FallbackField):
        pass

    class _FallbackChoiceField(_FallbackField):
        def __init__(self, *, choices: list[tuple[str, str]] = (), **kwargs: Any) -> None:  # type: ignore[assignment]
            super().__init__(**kwargs)
            self.choices = list(choices)

    class _FallbackIntegerField(_FallbackField):
        def __init__(
            self,
            *,
            min_value: int | None = None,
            max_value: int | None = None,
            **kwargs: Any,
        ) -> None:
            super().__init__(**kwargs)
            self.min_value = min_value
            self.max_value = max_value

    class _FallbackFormsNamespace:
        CharField = _FallbackCharField
        ChoiceField = _FallbackChoiceField
        IntegerField = _FallbackIntegerField
        PasswordInput = _FallbackPasswordInput

    _django_forms = _FallbackFormsNamespace  # type: ignore[assignment]

    def _SecretKeySettingsField(**kwargs: Any) -> _FallbackCharField:  # type: ignore[misc]
        kwargs.setdefault("widget", _FallbackPasswordInput(render_value=False))
        return _FallbackCharField(**kwargs)

    class _PretixOrderPayment:  # type: ignore[no-redef]
        PAYMENT_STATE_CREATED = "created"
        PAYMENT_STATE_PENDING = "pending"
        PAYMENT_STATE_CONFIRMED = "confirmed"
        PAYMENT_STATE_FAILED = "failed"
        PAYMENT_STATE_CANCELED = "canceled"
        PAYMENT_STATE_REFUNDED = "refunded"

    class _PretixOrderRefund:  # type: ignore[no-redef]
        REFUND_STATE_CREATED = "created"
        REFUND_STATE_TRANSIT = "transit"
        REFUND_STATE_EXTERNAL = "external"
        REFUND_STATE_DONE = "done"
        REFUND_STATE_FAILED = "failed"
        REFUND_STATE_CANCELED = "canceled"

    class _PretixBasePaymentProvider:  # type: ignore[no-redef]
        """Minimal pretix BasePaymentProvider base used when pretix is not installed."""

        identifier = ""
        verbose_name = ""
        public_name = ""

        def __init__(self, event: Any) -> None:
            self.event = event
            self.settings = _SettingsAccessor(event, self.identifier)

        @property
        def is_enabled(self) -> bool:
            val = self.settings.get("_enabled", True)
            return bool(val)

        @property
        def settings_form_fields(self) -> OrderedDict[str, Any]:
            return OrderedDict()

        def is_allowed(self, request: Any, total: Decimal | None = None) -> bool:
            del request
            return self.is_enabled and (total is None or Decimal(str(total)) > 0)

        def order_change_allowed(self, order: Any, request: Any = None) -> bool:
            del order, request
            return self.is_enabled

        def settings_form_clean(self, cleaned_data: dict[str, Any]) -> dict[str, Any]:
            return cleaned_data

        def payment_is_valid_session(self, request: Any) -> bool:
            return True

        def payment_refund_supported(self, payment: Any) -> bool:
            return False

        def payment_partial_refund_supported(self, payment: Any) -> bool:
            return False


class _SettingsAccessor:
    """Adapter reading ``payment_<identifier>_<key>`` from an event's settings store."""

    def __init__(self, event: Any, identifier: str) -> None:
        self._event = event
        self._prefix = f"payment_{identifier}_"

    def get(self, key: str, default: Any = None) -> Any:
        raw_settings = getattr(self._event, "settings", None)
        if raw_settings is None:
            return default
        prefixed = f"{self._prefix}{key}"
        if isinstance(raw_settings, Mapping):
            if prefixed in raw_settings:
                return raw_settings[prefixed]
            if key in raw_settings:
                return raw_settings[key]
            return default
        getter = getattr(raw_settings, "get", None)
        if callable(getter):
            val = getter(prefixed, None)
            if val is not None:
                return val
            return getter(key, default)
        return getattr(raw_settings, prefixed, getattr(raw_settings, key, default))

    def __getattr__(self, key: str) -> Any:
        return self.get(key)


PaymentException = _PretixPaymentException
ValidationError = _ValidationError
OrderPaymentStates = _PretixOrderPayment
OrderRefundStates = _PretixOrderRefund
SECRET_REDACTED = _SECRET_REDACTED

logger = logging.getLogger(__name__)

__all__ = (
    "HAS_PRETIX",
    "SECRET_REDACTED",
    "OrderPaymentStates",
    "OrderRefundStates",
    "PaymentException",
    "PaymosPaymentProvider",
    "ValidationError",
)

_DEFAULT_CANCEL_REASON = "Order payment canceled in pretix"


def _truncate_utf16(value: str, max_units: int) -> str:
    """Truncate ``value`` to at most ``max_units`` UTF-16 code units without splitting astral code points."""
    if max_units <= 0 or not value:
        return ""
    units = 0
    out: list[str] = []
    for ch in value:
        step = 2 if ord(ch) > 0xFFFF else 1
        if units + step > max_units:
            break
        out.append(ch)
        units += step
    return "".join(out)


def _network_choices() -> list[tuple[str, str]]:
    choices: list[tuple[str, str]] = [
        ("", _gettext_lazy("Auto (let payer select on Hosted Checkout)")),
    ]
    for net in DEPOSIT_NETWORKS:
        label = f"{net} (deposit-only)" if net in DEPOSIT_ONLY_NETWORKS else net
        choices.append((net, label))
    return choices


def _save_model(obj: Any, *, update_fields: list[str] | None = None) -> None:
    save = getattr(obj, "save", None)
    if not callable(save):
        return
    if update_fields is not None:
        try:
            save(update_fields=update_fields)
            return
        except TypeError:
            pass
    save()


def _parse_optional_int_in_range(raw: Any, field_name: str, min_val: int, max_val: int) -> int | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, bool):
        raise PaymosConfigurationError(f"{field_name} must be an integer between {min_val} and {max_val}.")
    if isinstance(raw, int):
        val = raw
    elif isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None
        if not stripped.isascii() or not stripped.isdigit() or len(stripped) > 10:
            raise PaymosConfigurationError(f"{field_name} must be an integer between {min_val} and {max_val}.")
        val = int(stripped)
    else:
        raise PaymosConfigurationError(f"{field_name} must be an integer between {min_val} and {max_val}.")
    if not (min_val <= val <= max_val):
        raise PaymosConfigurationError(f"{field_name} must be an integer between {min_val} and {max_val}.")
    return val


def _extract_order_products(payment: Any, currency: str) -> list[dict[str, Any]] | None:
    """Optionally extract pretix order positions into Paymos invoice line items (1..50)."""
    order = getattr(payment, "order", None)
    if order is None:
        return None
    positions_attr = getattr(order, "positions", None)
    if positions_attr is None:
        return None
    if callable(getattr(positions_attr, "all", None)):
        positions = list(positions_attr.all())
    elif isinstance(positions_attr, (list, tuple)):
        positions = list(positions_attr)
    else:
        return None

    if not positions:
        return None

    grouped: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
    for pos in positions:
        item = getattr(pos, "item", None)
        raw_name = getattr(item, "name", None) if item is not None else getattr(pos, "title", None)
        title = str(raw_name).strip() if raw_name is not None else "Event Ticket"
        if not title:
            title = "Event Ticket"
        title = title[:200]
        raw_price = getattr(pos, "price", None)
        if raw_price is None:
            continue
        try:
            dec_price = Decimal(str(raw_price))
        except InvalidOperation:
            continue
        if not dec_price.is_finite() or dec_price < 0:
            continue
        if dec_price == 0:
            unit_amount = "0"
        else:
            try:
                unit_amount = format_amount_for_currency(dec_price, currency)
            except PaymosConfigurationError:
                continue
        key = (title, unit_amount)
        if key in grouped:
            grouped[key]["quantity"] += 1
        else:
            if len(grouped) >= 50:
                break
            grouped[key] = {
                "title": title,
                "quantity": 1,
                "unit_amount": unit_amount,
            }

    return list(grouped.values()) if grouped else None


def _build_external_order_id(event: Any, payment: Any) -> str:
    full_id = getattr(payment, "full_id", None)
    if isinstance(full_id, str) and full_id.strip():
        slug = getattr(event, "slug", None)
        if isinstance(slug, str) and slug.strip():
            candidate = f"{slug.strip()}-{full_id.strip()}"
        else:
            candidate = full_id.strip()
    else:
        order = getattr(payment, "order", None)
        order_code = getattr(order, "code", None) or "ORDER"
        local_id = getattr(payment, "local_id", None) or getattr(payment, "pk", None) or 1
        slug = getattr(event, "slug", None)
        prefix = f"{slug.strip()}-" if isinstance(slug, str) and slug.strip() else ""
        candidate = f"{prefix}{order_code}-P-{local_id}"
    if candidate.lower().startswith("wgt_"):
        candidate = f"pretix-{candidate}"
    return _truncate_utf16(candidate, 128)


def _build_refund_order_id(event: Any, refund: Any) -> str:
    full_id = getattr(refund, "full_id", None)
    if isinstance(full_id, str) and full_id.strip():
        slug = getattr(event, "slug", None)
        prefix = f"{slug.strip()}-" if isinstance(slug, str) and slug.strip() else ""
        candidate = f"refund-{prefix}{full_id.strip()}"
    else:
        order = getattr(refund, "order", None)
        order_code = getattr(order, "code", None) or "ORDER"
        local_id = getattr(refund, "local_id", None) or getattr(refund, "pk", None) or 1
        candidate = f"refund-{order_code}-R-{local_id}"
    return _truncate_utf16(candidate, 200)


def _get_info_dict(obj: Any) -> dict[str, Any]:
    info_data = getattr(obj, "info_data", None)
    if isinstance(info_data, Mapping):
        return dict(info_data)
    return {}


def _is_redacted_sentinel(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    return stripped == SECRET_REDACTED or (len(stripped) >= 4 and set(stripped) == {"*"})


def _is_iframe_request(request: Any) -> bool:
    if request is None:
        return False
    session = getattr(request, "session", None)
    if isinstance(session, Mapping):
        return bool(session.get("iframe_session"))
    getter = getattr(session, "get", None)
    if callable(getter):
        return bool(getter("iframe_session", False))
    return False


class PaymosPaymentProvider(_PretixBasePaymentProvider):
    """pretix payment provider integrating Paymos Hosted Checkout & Merchant API v1."""

    identifier = "paymos"
    verbose_name = _gettext_lazy("Paymos (Stablecoins & XAUT)")
    public_name = _gettext_lazy("Pay with Stablecoins (Paymos)")
    execute_payment_needs_user = True

    def __init__(
        self,
        event: Any,
        *,
        api_base_url: str = API_BASE_URL,
        allow_loopback_http: bool = False,
        transport: HttpTransport | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        super().__init__(event)
        self._api_base_url = api_base_url
        self._allow_loopback_http = allow_loopback_http
        self._transport = transport
        self._clock = clock

    @property
    def settings_form_fields(self) -> OrderedDict[str, Any]:
        fields = list(super().settings_form_fields.items())
        fields.extend(
            [
                (
                    "project_id",
                    _django_forms.CharField(
                        label=_gettext_lazy("Paymos Project ID"),
                        help_text=_gettext_lazy(
                            "Prefixed project identifier (prj_...) from your Paymos dashboard."
                        ),
                        required=True,
                    ),
                ),
                (
                    "api_key",
                    _django_forms.CharField(
                        label=_gettext_lazy("Payment API Key"),
                        help_text=_gettext_lazy(
                            "Paymos Payment API key (pk_live_* for Production or pk_test_* for Sandbox). "
                            "Both environments use https://api.paymos.io."
                        ),
                        required=True,
                    ),
                ),
                (
                    "api_secret",
                    _SecretKeySettingsField(
                        label=_gettext_lazy("API Signing Secret"),
                        help_text=_gettext_lazy(
                            "Environment-matching Paymos HMAC-SHA256 signing secret (sk_live_* or sk_test_*)."
                        ),
                        required=True,
                    ),
                ),
                (
                    "webhook_secret",
                    _SecretKeySettingsField(
                        label=_gettext_lazy("Webhook Signing Secret"),
                        help_text=_gettext_lazy(
                            "Primary Paymos webhook signing secret (whsec_*) for X-Webhook-Signature verification."
                        ),
                        required=True,
                    ),
                ),
                (
                    "previous_webhook_secret",
                    _SecretKeySettingsField(
                        label=_gettext_lazy("Previous Webhook Signing Secret"),
                        help_text=_gettext_lazy(
                            "Optional previous whsec_* secret kept active during zero-downtime webhook secret rotation."
                        ),
                        required=False,
                    ),
                ),
                (
                    "webhook_tolerance_seconds",
                    _django_forms.IntegerField(
                        label=_gettext_lazy("Webhook Replay Tolerance (seconds)"),
                        help_text=_gettext_lazy(
                            "Maximum allowed webhook timestamp skew in seconds (0 to 86400; default 300)."
                        ),
                        required=False,
                        initial=DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
                        min_value=MIN_WEBHOOK_TOLERANCE_SECONDS,
                        max_value=MAX_WEBHOOK_TOLERANCE_SECONDS,
                    ),
                ),
                (
                    "preferred_network",
                    _django_forms.ChoiceField(
                        label=_gettext_lazy("Preferred Deposit Network"),
                        help_text=_gettext_lazy(
                            "Optional deposit network lock for crypto-priced events (USDT, USDC, USD1, DAI, XAUT). "
                            "Automatically omitted for fiat-priced events."
                        ),
                        required=False,
                        choices=_network_choices(),
                    ),
                ),
                (
                    "customer_fee_percent",
                    _django_forms.IntegerField(
                        label=_gettext_lazy("Customer Fee Pass-Through (%)"),
                        help_text=_gettext_lazy(
                            "Optional 0 to 100 percentage of the incoming Paymos processing fee passed to the payer."
                        ),
                        required=False,
                        min_value=0,
                        max_value=100,
                    ),
                ),
            ]
        )
        return OrderedDict(fields)

    def _setting(self, key: str, default: Any = None) -> Any:
        getter = getattr(self.settings, "get", None)
        if callable(getter):
            return getter(key, default)
        return getattr(self.settings, key, default)

    def _read_cleaned_field(self, cleaned_data: Mapping[str, Any], key: str) -> Any:
        prefixed = f"payment_{self.identifier}_{key}"
        if prefixed in cleaned_data:
            return cleaned_data[prefixed]
        return cleaned_data.get(key)

    def _resolve_secret_from_cleaned(self, cleaned_data: Mapping[str, Any], key: str) -> str:
        raw = self._read_cleaned_field(cleaned_data, key)
        if raw is None or (isinstance(raw, str) and not raw.strip()) or _is_redacted_sentinel(raw):
            stored = self._setting(key)
            return stored.strip() if isinstance(stored, str) else ""
        return str(raw).strip()

    def settings_form_clean(self, cleaned_data: dict[str, Any]) -> dict[str, Any]:
        """Validate Paymos settings form values while preserving unchanged redacted secrets."""
        cleaned_data = super().settings_form_clean(cleaned_data)
        enabled = self._read_cleaned_field(cleaned_data, "_enabled")
        if enabled is False:
            return cleaned_data

        project_id = self._read_cleaned_field(cleaned_data, "project_id")
        api_key = self._read_cleaned_field(cleaned_data, "api_key")
        api_secret = self._resolve_secret_from_cleaned(cleaned_data, "api_secret")
        webhook_secret = self._resolve_secret_from_cleaned(cleaned_data, "webhook_secret")

        raw_prev = self._read_cleaned_field(cleaned_data, "previous_webhook_secret")
        if _is_redacted_sentinel(raw_prev):
            stored_prev = self._setting("previous_webhook_secret")
            previous_webhook_secret = stored_prev.strip() if isinstance(stored_prev, str) else ""
        elif isinstance(raw_prev, str):
            previous_webhook_secret = raw_prev.strip()
        else:
            previous_webhook_secret = ""

        if not isinstance(project_id, str) or not project_id.strip() or contains_control_char(project_id):
            raise ValidationError("Paymos Project ID is required and must not contain control characters.")

        if not isinstance(api_key, str) or not api_key.strip():
            raise ValidationError("Paymos Payment API Key (pk_live_* or pk_test_*) is required.")
        clean_key = api_key.strip()

        try:
            key_meta = validate_credential_pair(clean_key, api_secret)
            if key_meta.role != KeyRole.PAYMENT:
                raise ValueError(
                    "Paymos pretix checkout requires a Payment API key (pk_live_* or pk_test_*)."
                )
        except ValueError as exc:
            raise ValidationError(sanitize_for_display(str(exc), (clean_key, api_secret))) from exc

        event_testmode = bool(getattr(self.event, "testmode", False))
        if event_testmode and key_meta.environment == KeyEnvironment.LIVE:
            raise ValidationError(
                "Live Paymos API keys (pk_live_*) cannot be configured when event test mode is enabled."
            )
        if not event_testmode and key_meta.environment == KeyEnvironment.SANDBOX:
            raise ValidationError(
                "Sandbox Paymos API keys (pk_test_*) cannot be configured when event test mode is disabled."
            )

        try:
            validate_webhook_secret(webhook_secret, expected_environment=key_meta.environment)
        except ValueError as exc:
            raise ValidationError(sanitize_for_display(str(exc), (webhook_secret,))) from exc

        if previous_webhook_secret:
            try:
                validate_webhook_secret(
                    previous_webhook_secret,
                    expected_environment=key_meta.environment,
                )
            except ValueError as exc:
                raise ValidationError(
                    sanitize_for_display(str(exc), (previous_webhook_secret,))
                ) from exc

        raw_tol = self._read_cleaned_field(cleaned_data, "webhook_tolerance_seconds")
        try:
            _parse_optional_int_in_range(
                raw_tol,
                "webhook_tolerance_seconds",
                MIN_WEBHOOK_TOLERANCE_SECONDS,
                MAX_WEBHOOK_TOLERANCE_SECONDS,
            )
        except PaymosConfigurationError as exc:
            raise ValidationError(str(exc)) from exc

        raw_fee = self._read_cleaned_field(cleaned_data, "customer_fee_percent")
        try:
            _parse_optional_int_in_range(raw_fee, "customer_fee_percent", 0, 100)
        except PaymosConfigurationError as exc:
            raise ValidationError(str(exc)) from exc

        return cleaned_data

    def _validated_key_metadata_or_none(self) -> Any:
        project_id = self._setting("project_id")
        api_key = self._setting("api_key")
        api_secret = self._setting("api_secret")
        webhook_secret = self._setting("webhook_secret")
        if (
            not isinstance(project_id, str)
            or not project_id.strip()
            or contains_control_char(project_id)
            or not isinstance(api_key, str)
            or not isinstance(api_secret, str)
            or not isinstance(webhook_secret, str)
        ):
            return None
        try:
            meta = validate_credential_pair(api_key.strip(), api_secret.strip())
            if meta.role != KeyRole.PAYMENT:
                return None
            validate_webhook_secret(webhook_secret.strip(), expected_environment=meta.environment)
            prev_secret = self._setting("previous_webhook_secret")
            if isinstance(prev_secret, str) and prev_secret.strip():
                validate_webhook_secret(prev_secret.strip(), expected_environment=meta.environment)
            return meta
        except ValueError:
            return None

    def _event_currency_supported(self) -> bool:
        raw_currency = getattr(self.event, "currency", None)
        return isinstance(raw_currency, str) and is_supported_currency(raw_currency.strip().upper())

    @property
    def test_mode_message(self) -> str | None:
        meta = self._validated_key_metadata_or_none()
        if meta is not None and meta.environment == KeyEnvironment.SANDBOX:
            return _gettext_lazy(
                "Paymos Sandbox mode (pk_test_*) is active on https://api.paymos.io. "
                "No real funds will be transferred."
            )
        return None

    def _key_matches_testmode(self, key_env: KeyEnvironment, *, order: Any = None) -> bool:
        event_testmode = bool(getattr(self.event, "testmode", False))
        expected_event_env = KeyEnvironment.SANDBOX if event_testmode else KeyEnvironment.LIVE
        if key_env != expected_event_env:
            return False
        if order is not None:
            order_testmode = getattr(order, "testmode", None)
            if isinstance(order_testmode, bool):
                expected_order_env = KeyEnvironment.SANDBOX if order_testmode else KeyEnvironment.LIVE
                if key_env != expected_order_env:
                    return False
        return True

    def is_allowed(self, request: Any, total: Decimal | None = None) -> bool:
        if not super().is_allowed(request, total=total):
            return False
        if total is not None:
            try:
                if Decimal(str(total)) <= 0:
                    return False
            except InvalidOperation:
                return False
        if not self._event_currency_supported():
            return False
        meta = self._validated_key_metadata_or_none()
        if meta is None:
            return False
        if not self._key_matches_testmode(meta.environment):
            return False
        return True

    def order_change_allowed(self, order: Any, request: Any = None) -> bool:
        if not super().order_change_allowed(order, request=request):
            return False
        if not self._event_currency_supported():
            return False
        meta = self._validated_key_metadata_or_none()
        if meta is None:
            return False
        if not self._key_matches_testmode(meta.environment, order=order):
            return False
        pending_sum = getattr(order, "pending_sum", None)
        if pending_sum is not None:
            try:
                if Decimal(str(pending_sum)) <= 0:
                    return False
            except InvalidOperation:
                return False
        return True

    def build_client(self) -> PaymosClient:
        """Instantiate a validated :class:`PaymosClient` from the event's Paymos settings."""
        project_id = self._setting("project_id")
        api_key = self._setting("api_key")
        api_secret = self._setting("api_secret")

        if not isinstance(api_key, str) or not api_key.strip():
            raise PaymentException("Paymos Payment API key is not configured.")
        if not isinstance(api_secret, str) or not api_secret.strip():
            raise PaymentException("Paymos API signing secret is not configured.")
        if not isinstance(project_id, str) or not project_id.strip():
            raise PaymentException("Paymos Project ID is not configured.")

        try:
            key_meta = classify_api_key(api_key.strip())
            if key_meta.role != KeyRole.PAYMENT:
                raise PaymosConfigurationError(
                    "Paymos pretix checkout requires a Payment API key (pk_live_* or pk_test_*)."
                )
            return PaymosClient(
                api_key=api_key.strip(),
                api_secret=api_secret.strip(),
                project_id=project_id.strip(),
                base_url=self._api_base_url,
                allow_loopback_http=self._allow_loopback_http,
                transport=self._transport,
                clock=self._clock,
            )
        except (ValueError, PaymosError) as exc:
            raise PaymentException(
                sanitize_for_display(str(exc), (str(api_key), str(api_secret)))
            ) from exc

    def payment_is_valid_session(self, request: Any) -> bool:
        return True

    def matching_id(self, payment: Any) -> str | None:
        info = _get_info_dict(payment)
        invoice_id = info.get("invoice_id")
        return invoice_id if isinstance(invoice_id, str) and invoice_id.strip() else None

    def refund_matching_id(self, refund: Any) -> str | None:
        info = _get_info_dict(refund)
        withdrawal_id = info.get("withdrawal_id")
        if isinstance(withdrawal_id, str) and withdrawal_id.strip():
            return withdrawal_id
        invoice_id = info.get("invoice_id")
        return invoice_id if isinstance(invoice_id, str) and invoice_id.strip() else None

    def settings_content_render(self, request: Any) -> str:
        del request
        slug = getattr(self.event, "slug", "<event>") or "<event>"
        organizer = getattr(self.event, "organizer", None)
        org_slug = getattr(organizer, "slug", "<organizer>") if organizer is not None else "<organizer>"
        webhook_path = f"/{html.escape(str(org_slug))}/{html.escape(str(slug))}/paymos/webhook/"
        return _mark_safe(
            '<div class="alert alert-info">'
            "<p><strong>Paymos Webhook Endpoint:</strong> Configure your event webhook URL in the "
            '<a href="https://app.paymos.io" target="_blank" rel="noopener noreferrer">Paymos Merchant Dashboard</a> '
            f"pointing to <code>{webhook_path}</code> and paste the signing secret (<code>whsec_*</code>) below.</p>"
            "</div>"
        )

    def payment_form_render(self, request: Any, total: Any = None, order: Any = None) -> str:
        del request, total, order
        stablecoins_str = ", ".join(STABLECOINS)
        gold_str = ", ".join(GOLD_BACKED_ASSETS)
        return _mark_safe(
            "<p>"
            f"Pay with 4 stablecoins ({html.escape(stablecoins_str)}) or gold-backed "
            f"{html.escape(gold_str)} across {len(DEPOSIT_NETWORKS)} mainnet invoice deposit networks "
            "via Paymos Hosted Checkout."
            "</p>"
        )

    def checkout_confirm_render(
        self,
        request: Any,
        order: Any = None,
        info_data: Mapping[str, Any] | None = None,
    ) -> str:
        del request, order, info_data
        return _mark_safe(
            "<p>After confirming your order, you will be redirected to "
            "Paymos Hosted Checkout to complete your crypto payment.</p>"
        )

    def payment_control_render(self, request: Any, payment: Any) -> str:
        del request
        info = _get_info_dict(payment)
        invoice_id = info.get("invoice_id")
        status = info.get("status")
        currency = info.get("currency")
        network = info.get("network")
        payment_url = info.get("payment_url")

        rows: list[str] = []
        if isinstance(invoice_id, str) and invoice_id:
            rows.append(f"<dt>Paymos Invoice ID</dt><dd>{html.escape(sanitize_for_display(invoice_id))}</dd>")
        if isinstance(status, str) and status:
            rows.append(f"<dt>Status</dt><dd>{html.escape(sanitize_for_display(status))}</dd>")
        if isinstance(currency, str) and currency:
            rows.append(f"<dt>Currency</dt><dd>{html.escape(sanitize_for_display(currency))}</dd>")
        if isinstance(network, str) and network:
            rows.append(f"<dt>Network</dt><dd>{html.escape(sanitize_for_display(network))}</dd>")
        if isinstance(payment_url, str) and is_valid_hosted_checkout_url(payment_url):
            safe_url = html.escape(payment_url, quote=True)
            rows.append(
                f'<dt>Hosted Checkout</dt><dd><a href="{safe_url}" target="_blank" '
                f'rel="noopener noreferrer">{safe_url}</a></dd>'
            )
        if not rows:
            return _mark_safe("<p>No Paymos invoice details recorded yet.</p>")
        return _mark_safe(f'<dl class="dl-horizontal">{"".join(rows)}</dl>')

    def refund_control_render(self, request: Any, refund: Any) -> str:
        del request
        info = _get_info_dict(refund)
        rows: list[str] = []
        for label, key in (
            ("Paymos Withdrawal ID", "withdrawal_id"),
            ("Paymos Invoice ID", "invoice_id"),
            ("Refund Mode", "mode"),
            ("Status", "status"),
            ("Amount", "amount"),
            ("Currency", "currency"),
            ("Network", "network"),
        ):
            val = info.get(key)
            if isinstance(val, str) and val:
                rows.append(f"<dt>{label}</dt><dd>{html.escape(sanitize_for_display(val))}</dd>")
        if not rows:
            return _mark_safe("<p>No Paymos refund details recorded yet.</p>")
        return _mark_safe(f'<dl class="dl-horizontal">{"".join(rows)}</dl>')

    def payment_pending_render(self, request: Any, payment: Any) -> str:
        info = _get_info_dict(payment)
        payment_url = info.get("payment_url")
        if isinstance(payment_url, str) and is_valid_hosted_checkout_url(payment_url):
            href = payment_url
            if _pretix_safelink is not None and _is_iframe_request(request):
                try:  # pragma: no cover - real pretix iframe helper
                    href = _pretix_safelink(payment_url, framebreak=True)
                except TypeError:
                    href = _pretix_safelink(payment_url)
            safe_url = html.escape(str(href), quote=True)
            return _mark_safe(
                f'<p>Your Paymos crypto payment is awaiting completion. '
                f'<a class="btn btn-primary" href="{safe_url}" rel="noopener noreferrer">'
                f"Complete payment on Paymos</a></p>"
            )
        return _mark_safe("<p>Your Paymos crypto payment is pending confirmation.</p>")

    def payment_refund_supported(self, payment: Any) -> bool:
        info = _get_info_dict(payment)
        invoice_id = info.get("invoice_id")
        if not isinstance(invoice_id, str):
            return False
        try:
            validate_prefixed_invoice_id(invoice_id)
            return True
        except ValueError:
            return False

    def payment_partial_refund_supported(self, payment: Any) -> bool:
        del payment
        # Paymos POST /v1/refunds supports server-calculated full and overpayment refunds only.
        return False

    def _assert_environment_matches(
        self,
        client: PaymosClient,
        *,
        order: Any = None,
        info: Mapping[str, Any] | None = None,
    ) -> bool:
        """Fail closed if event.testmode, order.testmode, or stored info['is_test'] disagrees with key env."""
        event_testmode = bool(getattr(self.event, "testmode", False))
        order_testmode = getattr(order, "testmode", None) if order is not None else None
        if (event_testmode or order_testmode is True) and client.key_metadata.environment == KeyEnvironment.LIVE:
            raise PaymentException(
                "Live Paymos API keys (pk_live_*) cannot be used for test-mode events or orders."
            )
        if (not event_testmode or order_testmode is False) and client.key_metadata.environment == KeyEnvironment.SANDBOX:
            raise PaymentException(
                "Sandbox Paymos API keys (pk_test_*) cannot be used for live (non-test-mode) events or orders."
            )

        expected_is_test = client.key_metadata.environment == KeyEnvironment.SANDBOX
        if info is not None and "is_test" in info:
            stored_is_test = info["is_test"]
            if not isinstance(stored_is_test, bool) or stored_is_test != expected_is_test:
                raise PaymentException(
                    "Stored payment environment does not match the configured Paymos API key."
                )
        return expected_is_test

    def execute_payment(self, request: Any, payment: Any) -> str:
        """Create a Paymos invoice via ``POST /v1/invoices`` and return the validated Hosted Checkout URL."""
        client = self.build_client()

        order = getattr(payment, "order", None)
        expected_is_test = self._assert_environment_matches(client, order=order)

        raw_currency = getattr(self.event, "currency", None)
        if not isinstance(raw_currency, str) or not is_supported_currency(raw_currency.strip().upper()):
            raise PaymentException(
                "Event currency is not supported by Paymos (requires one of 45 ISO 4217 fiats, "
                "4 stablecoins, or gold-backed XAUT)."
            )
        currency = raw_currency.strip().upper()

        raw_network = self._setting("preferred_network")
        network: str | None = None
        if isinstance(raw_network, str) and raw_network.strip() and is_crypto_currency(currency):
            network = raw_network.strip().upper()

        try:
            fee_percent = _parse_optional_int_in_range(
                self._setting("customer_fee_percent"),
                "customer_fee_percent",
                0,
                100,
            )
            formatted_amount = format_amount_for_currency(payment.amount, currency)
        except PaymosError as exc:
            raise PaymentException(redact_secrets(str(exc))) from exc

        external_order_id = _build_external_order_id(self.event, payment)
        client_id_raw = getattr(order, "email", None)
        client_id = (
            _truncate_utf16(client_id_raw.strip(), 200)
            if isinstance(client_id_raw, str) and client_id_raw.strip()
            else None
        )
        products = _extract_order_products(payment, currency)

        try:
            invoice = client.create_invoice(
                amount=formatted_amount,
                currency=currency,
                external_order_id=external_order_id,
                network=network,
                customer_fee_percent=fee_percent,
                client_id=client_id,
                products=products,
                validate_checkout_url=True,
            )
        except PaymosError as exc:
            logger.error("Paymos execute_payment failed: %s", redact_secrets(str(exc)))
            raise PaymentException(
                "Could not initiate Paymos crypto payment. Please try again or choose another payment method."
            ) from exc

        raw_url = invoice.get("payment_url")
        if not isinstance(raw_url, str):
            raise PaymentException("Paymos did not return a valid Hosted Checkout URL.")
        try:
            validated_url = validate_hosted_checkout_url(raw_url)
        except ValueError as exc:
            raise PaymentException("Paymos returned an untrusted Hosted Checkout URL.") from exc

        raw_invoice_id = invoice.get("invoice_id")
        if not isinstance(raw_invoice_id, str):
            raise PaymentException("Paymos did not return a valid invoice identifier.")
        try:
            clean_invoice_id = validate_invoice_id(raw_invoice_id)
        except ValueError as exc:
            raise PaymentException("Paymos returned a malformed invoice identifier.") from exc

        if "is_test" in invoice:
            raw_inv_is_test = invoice["is_test"]
            if not isinstance(raw_inv_is_test, bool) or raw_inv_is_test != expected_is_test:
                raise PaymentException(
                    "Paymos returned an invoice whose environment does not match the configured API key."
                )

        info = _get_info_dict(payment)
        info.update(
            {
                "invoice_id": clean_invoice_id,
                "payment_url": validated_url,
                "status": str(invoice.get("status") or "awaiting_client"),
                "external_order_id": external_order_id,
                "amount": formatted_amount,
                "currency": currency,
                "is_test": expected_is_test,
            }
        )
        if network is not None:
            info["network"] = network
        payment.info_data = info
        payment.state = OrderPaymentStates.PAYMENT_STATE_PENDING
        _save_model(payment, update_fields=["info", "state"])

        if _pretix_safelink is not None and _is_iframe_request(request):
            try:  # pragma: no cover - real pretix iframe break-out helper
                return str(_pretix_safelink(validated_url, framebreak=True))
            except TypeError:
                return str(_pretix_safelink(validated_url))
        return validated_url

    def cancel_payment(self, payment: Any, *, reason: str = _DEFAULT_CANCEL_REASON) -> None:
        """Cancel a pending Paymos invoice via ``POST /v1/invoices/{id}/cancel`` with required ``reason``."""
        current_state = getattr(payment, "state", None)
        if current_state == OrderPaymentStates.PAYMENT_STATE_CANCELED:
            return
        if current_state in (
            OrderPaymentStates.PAYMENT_STATE_CONFIRMED,
            OrderPaymentStates.PAYMENT_STATE_REFUNDED,
        ):
            raise PaymentException(
                "Cannot cancel an already confirmed or refunded Paymos payment."
            )

        info = _get_info_dict(payment)
        invoice_id = info.get("invoice_id")

        if isinstance(invoice_id, str) and invoice_id.strip():
            client = self.build_client()
            expected_is_test = self._assert_environment_matches(
                client,
                order=getattr(payment, "order", None),
                info=info,
            )
            try:
                response = client.cancel_invoice(invoice_id.strip(), reason=reason)
                if "is_test" in response:
                    raw_cancel_is_test = response["is_test"]
                    if not isinstance(raw_cancel_is_test, bool) or raw_cancel_is_test != expected_is_test:
                        raise PaymentException(
                            "Paymos returned a cancel response whose environment does not match the configured API key."
                        )
                info["status"] = str(response.get("status") or "cancelled")
            except PaymosApiError as exc:
                logger.warning(
                    "Paymos cancel_payment API rejected cancel for invoice_id=%s status=%s code=%s",
                    sanitize_for_display(invoice_id),
                    exc.status,
                    exc.code or "unknown",
                )
                raise PaymentException(
                    "Paymos invoice could not be canceled because it is no longer awaiting client selection."
                ) from exc
            except PaymosError as exc:
                logger.error("Paymos cancel_payment failed: %s", redact_secrets(str(exc)))
                raise PaymentException("Could not cancel Paymos invoice.") from exc

        payment.info_data = info
        payment.state = OrderPaymentStates.PAYMENT_STATE_CANCELED
        _save_model(payment, update_fields=["info", "state"])

    def execute_refund(self, refund: Any) -> None:
        """Create a server-calculated Paymos refund via ``POST /v1/refunds`` using ``inv_*`` invoice ID."""
        payment = getattr(refund, "payment", None)
        if payment is None:
            raise PaymentException("Cannot execute Paymos refund without an associated payment.")

        payment_info = _get_info_dict(payment)
        raw_invoice_id = payment_info.get("invoice_id")
        if not isinstance(raw_invoice_id, str):
            raise PaymentException("Original payment has no Paymos invoice_id for refund.")
        try:
            invoice_id = validate_prefixed_invoice_id(raw_invoice_id)
        except ValueError as exc:
            raise PaymentException(
                "Paymos refunds require a valid inv_* invoice identifier."
            ) from exc

        refund_info = _get_info_dict(refund)
        requested_mode = refund_info.get("mode")
        mode = "overpayment" if requested_mode == "overpayment" else "full"

        if mode == "full":
            if str(payment_info.get("status") or "").strip().lower() == "paid_over":
                raise PaymentException(
                    "Cannot execute a full refund on an overpaid Paymos invoice; "
                    "use overpayment mode or reconcile manually."
                )
            try:
                refund_dec = Decimal(str(refund.amount))
                payment_dec = Decimal(str(payment.amount))
            except InvalidOperation as exc:
                raise PaymentException("Invalid refund or payment amount.") from exc
            if refund_dec != payment_dec:
                raise PaymentException(
                    "Paymos only supports server-calculated full or overpayment refunds; "
                    "partial refund amounts are not supported."
                )

        external_order_id = _build_refund_order_id(self.event, refund)
        client = self.build_client()
        payment_order = getattr(payment, "order", None)
        refund_order = getattr(refund, "order", None)
        expected_is_test = self._assert_environment_matches(
            client,
            order=payment_order if payment_order is not None else refund_order,
            info=payment_info,
        )
        if refund_order is not None and refund_order is not payment_order:
            self._assert_environment_matches(client, order=refund_order)
        if "is_test" in refund_info:
            self._assert_environment_matches(client, info=refund_info)

        try:
            result = client.create_refund(
                invoice_id=invoice_id,
                mode=mode,
                external_order_id=external_order_id,
            )
        except PaymosError as exc:
            logger.error("Paymos execute_refund failed: %s", redact_secrets(str(exc)))
            raise PaymentException("Could not initiate Paymos refund.") from exc

        raw_refund_is_test = result.get("is_test")
        if not isinstance(raw_refund_is_test, bool) or raw_refund_is_test != expected_is_test:
            raise PaymentException(
                "Paymos returned a refund whose environment does not match the configured API key."
            )

        remote_status = str(result.get("status") or "created")
        refund_info.update(
            {
                "withdrawal_id": str(result.get("withdrawal_id") or ""),
                "invoice_id": str(result.get("invoice_id") or invoice_id),
                "mode": str(result.get("mode") or mode),
                "status": remote_status,
                "amount": str(result.get("amount") or ""),
                "currency": str(result.get("currency") or ""),
                "network": str(result.get("network") or ""),
                "external_order_id": external_order_id,
                "is_test": raw_refund_is_test,
            }
        )
        refund.info_data = refund_info

        if remote_status == "completed":
            _save_model(refund, update_fields=["info"])
            done_fn = getattr(refund, "done", None)
            if callable(done_fn):
                done_fn()
            else:
                refund.state = OrderRefundStates.REFUND_STATE_DONE
                _save_model(refund, update_fields=["state"])
        elif remote_status == "failed":
            refund.state = OrderRefundStates.REFUND_STATE_FAILED
            _save_model(refund, update_fields=["info", "state"])
        elif remote_status == "cancelled":
            refund.state = OrderRefundStates.REFUND_STATE_CANCELED
            _save_model(refund, update_fields=["info", "state"])
        else:
            refund.state = OrderRefundStates.REFUND_STATE_TRANSIT
            _save_model(refund, update_fields=["info", "state"])
