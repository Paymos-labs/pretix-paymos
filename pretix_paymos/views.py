"""CSRF-exempt fail-closed pretix webhook endpoint for Paymos events.

Security & wire guarantees:
- ``POST`` only (non-POST returns ``405`` RFC 9457 ProblemDetails with ``Allow: POST``).
- Strict ``Content-Length`` validation (malformed returns ``400 invalid_content_length``)
  and bounded chunked body reading (``request.read(max_bytes + 1)`` before touching
  ``request.body``) capped at ``<= 1 MiB`` -> ``413 payload_too_large``.
- Constant-time ``X-Webhook-Signature`` verification across ALL ``(secret, v1)``
  pairs supporting primary ``webhook_secret`` + optional ``previous_webhook_secret``
  and replay tolerance (``0..86400s``) BEFORE any UTF-8 or JSON decoding.
- Uniform ``401 invalid_signature`` RFC 9457 ProblemDetails on both signature
  failures and server misconfigurations (zero configuration oracle, zero leaks
  of internal exception strings or verification reasons).
- Strictly canonical Paymos webhook event routing (18 canonical events only):
  ``invoice.paid``, ``invoice.paid_over``, ``invoice.expired``,
  ``invoice.cancelled``, ``invoice.underpaid``, ``invoice.paid_late``,
  ``withdrawal.completed`` / ``withdrawal.failed`` / ``withdrawal.cancelled`` /
  ``withdrawal.completion_rewound`` (refund withdrawals).
- Anti-confusion binding verification (exact ``invoice_id``/``withdrawal_id``/
  ``external_order_id``, event ownership, ``project_id``, Live-vs-Sandbox
  ``is_test``/``order.testmode``, ``order.currency``/``order.amount``, and
  ``status`` consistency) before any state transition or ``info_data`` mutation.
- Event-scoped in-memory deduplication + bounded ``processed_event_ids`` persisted
  in ``info_data`` for multi-worker DB-level idempotency, with automatic unmark on
  ``payment_not_found``/``refund_not_found`` so commit-race retries succeed.
"""

from __future__ import annotations

import contextlib
import json
import logging
from collections.abc import Callable, Mapping
from decimal import Decimal, InvalidOperation
from typing import Any

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
)
from .payment import OrderPaymentStates, OrderRefundStates, _get_info_dict, _save_model
from .problem_details import build_problem_details
from .redactor import (
    KeyEnvironment,
    classify_api_key,
    classify_webhook_secret_environment,
    redact_secrets,
    sanitize_for_display,
)
from .webhooks import (
    MAX_WEBHOOK_JSON_DEPTH,
    EventDeduplicator,
    WebhookDeduplicationStore,
    WebhookPayloadError,
    strict_json_loads,
    validate_webhook_envelope,
    verify_webhook_signature_detailed,
)

try:  # pragma: no cover - active inside real Django / pretix deployments
    from django.conf import settings as _django_settings
    if not _django_settings.configured:
        raise ImportError("Django settings are not configured")
    from django.core.exceptions import RequestDataTooBig as _RequestDataTooBig
    from django.db import transaction as _django_transaction
    from django.db.models import Q as _django_Q
    from django.http import HttpResponse as _DjangoHttpResponse
    from django.utils.decorators import method_decorator as _method_decorator
    from django.views import View as _BaseView
    from django.views.decorators.csrf import csrf_exempt as _csrf_exempt

    HAS_DJANGO = True
except ImportError:
    HAS_DJANGO = False
    _django_transaction = None  # type: ignore[assignment]
    _django_Q = None  # type: ignore[assignment]

    class _RequestDataTooBig(Exception):  # type: ignore[no-redef]
        pass

    class _DjangoHttpResponse:  # type: ignore[no-redef]
        """Minimal Django-compatible HttpResponse fallback for standalone tests."""

        def __init__(
            self,
            content: str | bytes = b"",
            *,
            status: int = 200,
            content_type: str = "application/json; charset=utf-8",
        ) -> None:
            self.content: bytes = content.encode("utf-8") if isinstance(content, str) else bytes(content)
            self.status_code: int = status
            self._headers: dict[str, str] = {"Content-Type": content_type}
            self._headers_lower: dict[str, str] = {"content-type": "Content-Type"}

        def __setitem__(self, header: str, value: str) -> None:
            lower = header.lower()
            existing = self._headers_lower.get(lower)
            if existing is not None and existing != header:
                del self._headers[existing]
            self._headers[header] = value
            self._headers_lower[lower] = header

        def __getitem__(self, header: str) -> str:
            canonical = self._headers_lower[header.lower()]
            return self._headers[canonical]

        def get(self, header: str, default: str | None = None) -> str | None:
            canonical = self._headers_lower.get(header.lower())
            if canonical is None:
                return default
            return self._headers[canonical]

        @property
        def headers(self) -> dict[str, str]:
            return dict(self._headers)

        def json(self) -> Any:
            return json.loads(self.content.decode("utf-8"))

    def _csrf_exempt(view_func: Any) -> Any:
        view_func.csrf_exempt = True
        return view_func

    def _method_decorator(decorator: Any, name: str = "") -> Callable[[type], type]:
        def _wrap(cls: type) -> type:
            cls.csrf_exempt = True  # type: ignore[attr-defined]
            if name and hasattr(cls, name):
                setattr(cls, name, decorator(getattr(cls, name)))
            return cls

        return _wrap

    class _BaseView:  # type: ignore[no-redef]
        http_method_names: list[str] = ["get", "post", "put", "patch", "delete", "head", "options"]

        def __init__(self, **kwargs: Any) -> None:
            for key, value in kwargs.items():
                setattr(self, key, value)

        @classmethod
        def as_view(cls, **initkwargs: Any) -> Callable[..., Any]:
            def view(request: Any, *args: Any, **kwargs: Any) -> Any:
                self = cls(**initkwargs)
                return self.dispatch(request, *args, **kwargs)

            view.view_class = cls  # type: ignore[attr-defined]
            view.view_initkwargs = initkwargs  # type: ignore[attr-defined]
            view.csrf_exempt = getattr(cls, "csrf_exempt", False)  # type: ignore[attr-defined]
            return view

        def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            method = str(getattr(request, "method", "") or "").lower()
            if method in self.http_method_names:
                handler = getattr(self, method, self.http_method_not_allowed)
            else:
                handler = self.http_method_not_allowed
            return handler(request, *args, **kwargs)

        def http_method_not_allowed(self, request: Any, *args: Any, **kwargs: Any) -> Any:
            return _DjangoHttpResponse(b"", status=405)


logger = logging.getLogger(__name__)

__all__ = (
    "HAS_DJANGO",
    "PaymosWebhookView",
    "paymos_webhook_view",
    "process_webhook_event",
)

_MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS = 18
_MAX_TOLERANCE_DIGITS = 10
_MAX_PROCESSED_EVENT_IDS = 50
_SERVER_MISCONFIG_REASONS = frozenset(
    {"invalid_secret", "invalid_tolerance", "invalid_timestamp"}
)
_DEFAULT_DEDUPLICATOR = EventDeduplicator()

_EXPECTED_STATUS_BY_EVENT: dict[str, frozenset[str]] = {
    "invoice.paid": frozenset({"paid"}),
    "invoice.paid_over": frozenset({"paid_over"}),
    "invoice.expired": frozenset({"expired"}),
    "invoice.cancelled": frozenset({"cancelled"}),
    "invoice.underpaid": frozenset({"underpaid"}),
    "withdrawal.completed": frozenset({"completed"}),
    "withdrawal.failed": frozenset({"failed"}),
    "withdrawal.cancelled": frozenset({"cancelled"}),
    "withdrawal.completion_rewound": frozenset({"signed"}),
}


def _problem_response(
    status: int,
    code: str,
    detail: str,
    *,
    extra_headers: Mapping[str, str] | None = None,
) -> Any:
    problem = build_problem_details(status=status, code=code, detail=detail)
    body_json, status_code, headers = problem.to_http_response(extra_headers=extra_headers)
    response = _DjangoHttpResponse(
        body_json,
        status=status_code,
        content_type=headers["Content-Type"],
    )
    for k, v in headers.items():
        if k.lower() != "content-type":
            response[k] = v
    return response


def _json_ok_response(payload: Mapping[str, Any]) -> Any:
    body = json.dumps(dict(payload), separators=(",", ":"), ensure_ascii=False)
    response = _DjangoHttpResponse(
        body,
        status=200,
        content_type="application/json; charset=utf-8",
    )
    response["X-Content-Type-Options"] = "nosniff"
    response["Cache-Control"] = "no-store"
    return response


def _invalid_signature_response() -> Any:
    return _problem_response(401, "invalid_signature", "Invalid webhook signature.")


def _server_config_error(log_reason: str) -> Any:
    logger.error("Paymos pretix webhook endpoint misconfigured: %s", log_reason)
    return _invalid_signature_response()


def _get_header(request: Any, name: str) -> str | None:
    headers = getattr(request, "headers", None)
    if headers is not None:
        direct = headers.get(name) if hasattr(headers, "get") else None
        if direct is not None:
            return str(direct)
        target = name.lower()
        items = headers.items() if hasattr(headers, "items") else ()
        for key, value in items:
            if str(key).lower() == target and value is not None:
                return str(value)
    meta = getattr(request, "META", None)
    if isinstance(meta, Mapping):
        meta_key = "HTTP_" + name.upper().replace("-", "_")
        if meta_key in meta and meta[meta_key] is not None:
            return str(meta[meta_key])
        if name.lower() == "content-length" and meta.get("CONTENT_LENGTH") is not None:
            return str(meta["CONTENT_LENGTH"])
    return None


def _read_event_setting(event: Any, key: str, default: Any = None) -> Any:
    if event is None:
        return default
    settings_obj = getattr(event, "settings", None)
    if settings_obj is None:
        return default
    prefixed = f"payment_paymos_{key}"
    if isinstance(settings_obj, Mapping):
        if prefixed in settings_obj:
            return settings_obj[prefixed]
        if key in settings_obj:
            return settings_obj[key]
        return default
    getter = getattr(settings_obj, "get", None)
    if callable(getter):
        val = getter(prefixed, None)
        if val is not None:
            return val
        return getter(key, default)
    return getattr(settings_obj, prefixed, getattr(settings_obj, key, default))


def _event_scope_key(event: Any) -> str:
    if event is None:
        return "global"
    pk = getattr(event, "pk", None)
    slug = getattr(event, "slug", None)
    organizer = getattr(event, "organizer", None)
    org_slug = getattr(organizer, "slug", None) if organizer is not None else None
    parts = [str(p) for p in (org_slug, slug, pk) if p is not None and str(p).strip()]
    return ":".join(parts) if parts else f"id:{id(event)}"


def _events_equal(event_a: Any, event_b: Any) -> bool:
    if event_a is event_b:
        return True
    pk_a = getattr(event_a, "pk", None)
    pk_b = getattr(event_b, "pk", None)
    if pk_a is not None and pk_b is not None:
        return bool(pk_a == pk_b)
    return bool(event_a == event_b)


def _match_payment_in_iterable(
    payments: Any,
    invoice_id: str | None,
    external_order_id: str | None,
) -> Any:
    """Match a payment strictly: reject any candidate with conflicting invoice_id or external_order_id."""
    fallback_match: Any = None
    for payment in payments:
        info = _get_info_dict(payment)
        stored_inv = info.get("invoice_id")
        stored_ext = info.get("external_order_id")

        if invoice_id and stored_inv and stored_inv != invoice_id:
            continue
        if external_order_id and stored_ext and stored_ext != external_order_id:
            continue

        if invoice_id and stored_inv == invoice_id:
            return payment
        if external_order_id and stored_ext == external_order_id and fallback_match is None:
            fallback_match = payment
    return fallback_match


def _default_find_payment(event: Any, invoice_id: str | None, external_order_id: str | None) -> Any:
    """Locate a matching pretix ``OrderPayment`` for ``event`` via ORM (pre-filtered + locked) or mock list."""
    if event is None or (not invoice_id and not external_order_id):
        return None

    mock_payments = getattr(event, "paymos_payments", None)
    if isinstance(mock_payments, (list, tuple)):
        return _match_payment_in_iterable(mock_payments, invoice_id, external_order_id)

    try:  # pragma: no cover - Django ORM lookup in real pretix
        from pretix.base.models import OrderPayment

        qs = OrderPayment.objects.filter(order__event=event, provider="paymos")
        if _django_Q is not None:
            query_filter = _django_Q()
            if invoice_id:
                query_filter |= _django_Q(info__contains=invoice_id)
            if external_order_id:
                query_filter |= _django_Q(info__contains=external_order_id)
            qs = qs.filter(query_filter)
        qs = qs.select_for_update().order_by("-created")
        return _match_payment_in_iterable(qs, invoice_id, external_order_id)
    except ImportError:
        return None


def _match_refund_in_iterable(
    refunds: Any,
    withdrawal_id: str | None,
    invoice_id: str | None,
    external_order_id: str | None,
) -> Any:
    """Match a refund strictly: reject any candidate with conflicting withdrawal/invoice/order IDs."""
    invoice_match: Any = None
    for refund in refunds:
        info = _get_info_dict(refund)
        stored_wdr = info.get("withdrawal_id")
        stored_inv = info.get("invoice_id")
        stored_ext = info.get("external_order_id")

        if withdrawal_id and stored_wdr and stored_wdr != withdrawal_id:
            continue
        if invoice_id and stored_inv and stored_inv != invoice_id:
            continue
        if external_order_id and stored_ext and stored_ext != external_order_id:
            continue

        if withdrawal_id and stored_wdr == withdrawal_id:
            return refund
        if external_order_id and stored_ext == external_order_id:
            return refund
        if invoice_id and stored_inv == invoice_id and invoice_match is None:
            invoice_match = refund
    return invoice_match


def _default_find_refund(
    event: Any,
    withdrawal_id: str | None,
    invoice_id: str | None,
    external_order_id: str | None,
) -> Any:
    """Locate a matching pretix ``OrderRefund`` for ``event`` via ORM (pre-filtered + locked) or mock list."""
    if event is None or (not withdrawal_id and not invoice_id and not external_order_id):
        return None

    mock_refunds = getattr(event, "paymos_refunds", None)
    if isinstance(mock_refunds, (list, tuple)):
        return _match_refund_in_iterable(mock_refunds, withdrawal_id, invoice_id, external_order_id)

    try:  # pragma: no cover - Django ORM lookup in real pretix
        from pretix.base.models import OrderRefund

        qs = OrderRefund.objects.filter(order__event=event, provider="paymos")
        if _django_Q is not None:
            query_filter = _django_Q()
            if withdrawal_id:
                query_filter |= _django_Q(info__contains=withdrawal_id)
            if external_order_id:
                query_filter |= _django_Q(info__contains=external_order_id)
            if invoice_id:
                query_filter |= _django_Q(info__contains=invoice_id)
            qs = qs.filter(query_filter)
        qs = qs.select_for_update().order_by("-created")
        return _match_refund_in_iterable(qs, withdrawal_id, invoice_id, external_order_id)
    except ImportError:
        return None


def _extract_invoice_identifiers(data: Mapping[str, Any]) -> tuple[str | None, str | None]:
    raw_invoice_id = data.get("invoice_id")
    invoice_id = raw_invoice_id.strip() if isinstance(raw_invoice_id, str) and raw_invoice_id.strip() else None

    external_order_id: str | None = None
    order_obj = data.get("order")
    if isinstance(order_obj, Mapping):
        raw_ext = order_obj.get("external_id")
        if isinstance(raw_ext, str) and raw_ext.strip():
            external_order_id = raw_ext.strip()
    if external_order_id is None:
        raw_top_ext = data.get("external_order_id")
        if isinstance(raw_top_ext, str) and raw_top_ext.strip():
            external_order_id = raw_top_ext.strip()
    return invoice_id, external_order_id


def _is_refund_withdrawal_event(data: Mapping[str, Any]) -> bool:
    raw_inv = data.get("invoice_id")
    return data.get("type") == "refund" or (isinstance(raw_inv, str) and bool(raw_inv.strip()))


def _is_local_event_refund(
    pretix_event: Any,
    find_payment: Callable[[Any, str | None, str | None], Any],
    invoice_id: str | None,
    ext_id: str | None,
    *,
    mode: str | None = None,
) -> bool:
    """Return True iff this missing refund is a genuine local pretix OrderRefund commit race."""
    del find_payment, invoice_id
    if isinstance(mode, str) and mode.strip().lower() == "overpayment":
        return False
    slug = getattr(pretix_event, "slug", None)
    if isinstance(slug, str):
        clean_slug = slug.strip()
        if clean_slug and ext_id and ext_id.startswith(f"refund-{clean_slug}-"):
            return True
    return False


def _classify_missing_refund(
    pretix_event: Any,
    find_payment: Callable[[Any, str | None, str | None], Any],
    invoice_id: str | None,
    ext_id: str | None,
    data: Mapping[str, Any],
) -> str:
    """Classify a missing refund as local commit race (refund_not_found), external/overpayment, or foreign."""
    raw_mode = data.get("mode")
    mode = raw_mode.strip().lower() if isinstance(raw_mode, str) else ""
    if _is_local_event_refund(pretix_event, find_payment, invoice_id, ext_id, mode=mode):
        return "refund_not_found"
    if mode == "overpayment" or (invoice_id and find_payment(pretix_event, invoice_id, None) is not None):
        return "observed_external_refund"
    return "ignored_foreign_refund"


def _is_foreign_event_invoice(
    pretix_event: Any,
    data: Mapping[str, Any],
    ext_id: str | None,
) -> bool:
    """Return True when an unmatched invoice event belongs to a different Paymos project or pretix event."""
    raw_project_id = data.get("project_id")
    configured_project = _read_event_setting(pretix_event, "project_id")
    if (
        isinstance(raw_project_id, str)
        and raw_project_id.strip()
        and isinstance(configured_project, str)
        and configured_project.strip()
        and raw_project_id.strip() != configured_project.strip()
    ):
        return True

    slug = getattr(pretix_event, "slug", None)
    if isinstance(slug, str) and slug.strip() and ext_id:
        clean_slug = slug.strip()
        if not (ext_id.startswith(f"{clean_slug}-") or ext_id.startswith(f"pretix-{clean_slug}-")):
            return True
    return False


def _missing_payment_outcome(
    pretix_event: Any,
    find_payment: Callable[[Any, str | None, str | None], Any],
    event_type: str,
    data: Mapping[str, Any],
    invoice_id: str | None,
    ext_id: str | None,
) -> dict[str, Any]:
    """Distinguish local external_order_id conflicts, foreign invoices, and genuine local commit races."""
    if invoice_id and ext_id and find_payment(pretix_event, invoice_id, None) is not None:
        return {
            "handled": False,
            "action": "binding_mismatch",
            "reason": "external_order_id_mismatch",
            "event_type": event_type,
        }
    if _is_foreign_event_invoice(pretix_event, data, ext_id):
        return {
            "handled": True,
            "action": "ignored_foreign_invoice",
            "event_type": event_type,
        }
    return {"handled": False, "action": "payment_not_found", "event_type": event_type}


def _configured_env_is_test(event: Any) -> bool | None:
    api_key = _read_event_setting(event, "api_key")
    if not isinstance(api_key, str) or not api_key.strip():
        return None
    try:
        meta = classify_api_key(api_key.strip())
    except ValueError:
        return None
    return meta.environment == KeyEnvironment.SANDBOX


def _has_strict_bool_is_test(data: Mapping[str, Any]) -> bool:
    return "is_test" in data and isinstance(data["is_test"], bool)


def _verify_common_bindings(
    obj: Any,
    event_type: str,
    data: Mapping[str, Any],
    pretix_event: Any,
) -> str | None:
    """Validate event ownership, project_id, Live-vs-Sandbox is_test, and status consistency.

    Returns ``None`` on success, or a short safe mismatch reason string on failure.
    """
    order = getattr(obj, "order", None)
    if pretix_event is not None and order is not None:
        order_event = getattr(order, "event", None)
        if order_event is not None and not _events_equal(order_event, pretix_event):
            return "event_mismatch"

    # Verify project_id when both webhook payload and event settings provide it.
    raw_project_id = data.get("project_id")
    configured_project = _read_event_setting(pretix_event, "project_id")
    if raw_project_id is not None:
        if not isinstance(raw_project_id, str) or not raw_project_id.strip():
            return "invalid_project_id"
        if isinstance(configured_project, str) and configured_project.strip():
            if raw_project_id.strip() != configured_project.strip():
                return "project_mismatch"

    # Verify status matches event_type when status is provided in payload.
    expected_statuses = _EXPECTED_STATUS_BY_EVENT.get(event_type)
    if expected_statuses is not None and "status" in data and data["status"] is not None:
        raw_status = data["status"]
        if not isinstance(raw_status, str) or raw_status not in expected_statuses:
            return "status_mismatch"

    # Fail closed unless data["is_test"] is an explicit boolean (never accept missing/None/int/str).
    if not _has_strict_bool_is_test(data):
        return "invalid_is_test"
    webhook_is_test: bool = data["is_test"]

    # Verify internal consistency across ALL expected_test_flags (stored info, configured API key,
    # order.testmode, and event.testmode) AND strict match with webhook data["is_test"].
    info = _get_info_dict(obj)
    expected_test_flags: list[bool] = []
    if "is_test" in info and info["is_test"] is not None:
        if not isinstance(info["is_test"], bool):
            return "invalid_is_test"
        expected_test_flags.append(info["is_test"])
    cfg_is_test = _configured_env_is_test(pretix_event)
    if cfg_is_test is not None:
        expected_test_flags.append(cfg_is_test)
    order_testmode = getattr(order, "testmode", None)
    if isinstance(order_testmode, bool):
        expected_test_flags.append(order_testmode)
    if pretix_event is not None:
        event_testmode = getattr(pretix_event, "testmode", None)
        if isinstance(event_testmode, bool):
            expected_test_flags.append(event_testmode)

    if not expected_test_flags or len(set(expected_test_flags)) != 1:
        return "environment_mismatch"
    if webhook_is_test != expected_test_flags[0]:
        return "environment_mismatch"

    return None


def _verify_payment_bindings(
    payment: Any,
    event_type: str,
    data: Mapping[str, Any],
    pretix_event: Any,
    *,
    check_amount_and_currency: bool = False,
) -> str | None:
    common_err = _verify_common_bindings(payment, event_type, data, pretix_event)
    if common_err is not None:
        return common_err

    info = _get_info_dict(payment)
    invoice_id, ext_id = _extract_invoice_identifiers(data)
    stored_inv = info.get("invoice_id")
    stored_ext = info.get("external_order_id")

    if invoice_id and stored_inv and stored_inv != invoice_id:
        return "invoice_id_mismatch"
    if ext_id and stored_ext and stored_ext != ext_id:
        return "external_order_id_mismatch"

    if check_amount_and_currency:
        order_data = data.get("order")
        if isinstance(order_data, Mapping):
            raw_curr = order_data.get("currency")
            if raw_curr is not None:
                if not isinstance(raw_curr, str) or not raw_curr.strip():
                    return "invalid_currency"
                webhook_curr = raw_curr.strip().upper()
                event_curr = getattr(pretix_event, "currency", None)
                if isinstance(event_curr, str) and event_curr.strip():
                    if webhook_curr != event_curr.strip().upper():
                        return "currency_mismatch"
                stored_curr = info.get("currency")
                if isinstance(stored_curr, str) and stored_curr.strip():
                    if webhook_curr != stored_curr.strip().upper():
                        return "currency_mismatch"

            raw_amt = order_data.get("amount")
            if raw_amt is not None:
                try:
                    webhook_amt = Decimal(str(raw_amt))
                    payment_amt = Decimal(str(payment.amount))
                except (InvalidOperation, ValueError, TypeError):
                    return "invalid_amount"
                if not webhook_amt.is_finite() or webhook_amt != payment_amt:
                    return "amount_mismatch"

    return None


def _verify_refund_bindings(
    refund: Any,
    event_type: str,
    data: Mapping[str, Any],
    pretix_event: Any,
) -> str | None:
    common_err = _verify_common_bindings(refund, event_type, data, pretix_event)
    if common_err is not None:
        return common_err

    info = _get_info_dict(refund)
    raw_wdr = data.get("withdrawal_id")
    wdr_id = raw_wdr.strip() if isinstance(raw_wdr, str) and raw_wdr.strip() else None
    raw_inv = data.get("invoice_id")
    inv_id = raw_inv.strip() if isinstance(raw_inv, str) and raw_inv.strip() else None
    raw_ext = data.get("external_order_id")
    ext_id = raw_ext.strip() if isinstance(raw_ext, str) and raw_ext.strip() else None

    stored_wdr = info.get("withdrawal_id")
    stored_inv = info.get("invoice_id")
    stored_ext = info.get("external_order_id")

    if wdr_id and stored_wdr and stored_wdr != wdr_id:
        return "withdrawal_id_mismatch"
    if inv_id and stored_inv and stored_inv != inv_id:
        return "invoice_id_mismatch"
    if ext_id and stored_ext and stored_ext != ext_id:
        return "external_order_id_mismatch"

    return None


def _has_processed_event(info: Mapping[str, Any], event_id: str) -> bool:
    seen = info.get("processed_event_ids")
    return isinstance(seen, list) and event_id in seen


def _record_processed_event(info: dict[str, Any], event_id: str) -> None:
    seen = info.get("processed_event_ids")
    entries = [str(item) for item in seen if isinstance(item, str)] if isinstance(seen, list) else []
    if event_id not in entries:
        entries.append(event_id)
    if len(entries) > _MAX_PROCESSED_EVENT_IDS:
        entries = entries[-_MAX_PROCESSED_EVENT_IDS:]
    info["processed_event_ids"] = entries
    info["last_event_id"] = event_id


def _is_quota_exceeded_error(exc: Exception) -> bool:
    if type(exc).__name__ == "QuotaExceededException":
        return True
    try:  # pragma: no cover - real pretix QuotaExceededException check
        from pretix.base.models import Quota

        return isinstance(exc, Quota.QuotaExceededException)
    except ImportError:
        return False


def _log_order_action(order: Any, action: str, data: dict[str, Any]) -> None:
    log_fn = getattr(order, "log_action", None)
    if callable(log_fn):
        try:
            log_fn(action, data=data)
        except TypeError:
            log_fn(action)


def _atomic_context() -> Any:
    if _django_transaction is not None and hasattr(_django_transaction, "atomic"):
        return _django_transaction.atomic()
    return contextlib.nullcontext()


def process_webhook_event(
    event_payload: Mapping[str, Any],
    *,
    pretix_event: Any = None,
    payment_finder: Callable[[Any, str | None, str | None], Any] | None = None,
    refund_finder: Callable[[Any, str | None, str | None, str | None], Any] | None = None,
) -> dict[str, Any]:
    """Apply a cryptographically verified canonical Paymos webhook event to pretix orders/payments/refunds."""
    event_id = str(event_payload["event_id"])
    event_type = str(event_payload["event_type"])
    occurred_at = event_payload.get("occurred_at")
    data = event_payload.get("data")
    if not isinstance(data, Mapping):
        data = {}

    find_payment = payment_finder if payment_finder is not None else _default_find_payment
    find_refund = refund_finder if refund_finder is not None else _default_find_refund

    with _atomic_context():
        if event_type in ("invoice.paid", "invoice.paid_over"):
            if not _has_strict_bool_is_test(data):
                logger.warning(
                    "Paymos webhook rejected due to invalid_is_test for event_type=%s",
                    sanitize_for_display(event_type),
                )
                return {
                    "handled": False,
                    "action": "invalid_payload",
                    "reason": "invalid_is_test",
                    "event_type": event_type,
                }
            invoice_id, ext_id = _extract_invoice_identifiers(data)
            payment = find_payment(pretix_event, invoice_id, ext_id)
            if payment is None:
                return _missing_payment_outcome(
                    pretix_event, find_payment, event_type, data, invoice_id, ext_id
                )

            mismatch = _verify_payment_bindings(
                payment,
                event_type,
                data,
                pretix_event,
                check_amount_and_currency=True,
            )
            if mismatch is not None:
                logger.warning(
                    "Paymos webhook rejected due to %s for event_type=%s",
                    mismatch,
                    sanitize_for_display(event_type),
                )
                return {
                    "handled": False,
                    "action": "binding_mismatch",
                    "reason": mismatch,
                    "event_type": event_type,
                }

            info = _get_info_dict(payment)
            if _has_processed_event(info, event_id):
                return {"handled": True, "action": "duplicate_event", "event_type": event_type}

            # Check terminal non-confirmed states strictly BEFORE mutating info["status"] or confirming.
            current_state = getattr(payment, "state", None)
            if current_state in (
                OrderPaymentStates.PAYMENT_STATE_FAILED,
                OrderPaymentStates.PAYMENT_STATE_CANCELED,
                OrderPaymentStates.PAYMENT_STATE_REFUNDED,
            ):
                info["settled_after_terminal"] = True
                _record_processed_event(info, event_id)
                payment.info_data = info
                _save_model(payment, update_fields=["info"])
                return {
                    "handled": True,
                    "action": "ignored_terminal_payment",
                    "event_type": event_type,
                }

            info["status"] = "paid_over" if event_type == "invoice.paid_over" else "paid"
            if invoice_id and not info.get("invoice_id"):
                info["invoice_id"] = invoice_id
            payment_obj = data.get("payment")
            if isinstance(payment_obj, Mapping):
                if isinstance(payment_obj.get("network"), str):
                    info["network"] = payment_obj["network"]
                if isinstance(payment_obj.get("currency"), str):
                    info["paid_currency"] = payment_obj["currency"]
            _record_processed_event(info, event_id)
            payment.info_data = info

            if getattr(payment, "state", None) == OrderPaymentStates.PAYMENT_STATE_CONFIRMED:
                _save_model(payment, update_fields=["info"])
                return {"handled": True, "action": "already_confirmed", "event_type": event_type}

            _save_model(payment, update_fields=["info"])
            confirm_fn = getattr(payment, "confirm", None)
            if callable(confirm_fn):
                try:
                    confirm_fn()
                except Exception as exc:
                    if _is_quota_exceeded_error(exc):
                        info["quota_exceeded"] = True
                        payment.info_data = info
                        _save_model(payment, update_fields=["info"])
                        order = getattr(payment, "order", None)
                        if order is not None:
                            _log_order_action(
                                order,
                                "pretix.event.order.payment.failed",
                                {"event_id": event_id, "reason": "quota_exceeded"},
                            )
                        logger.error(
                            "Paymos webhook payment.confirm() hit QuotaExceededException for event_id=%s",
                            sanitize_for_display(event_id),
                        )
                        return {"handled": True, "action": "quota_exceeded", "event_type": event_type}
                    raise
            else:
                payment.state = OrderPaymentStates.PAYMENT_STATE_CONFIRMED
                _save_model(payment, update_fields=["state"])
            return {"handled": True, "action": "payment_confirmed", "event_type": event_type}

        if event_type in ("invoice.expired", "invoice.underpaid"):
            if not _has_strict_bool_is_test(data):
                logger.warning("Paymos webhook rejected due to invalid_is_test for %s", event_type)
                return {
                    "handled": False,
                    "action": "invalid_payload",
                    "reason": "invalid_is_test",
                    "event_type": event_type,
                }
            invoice_id, ext_id = _extract_invoice_identifiers(data)
            payment = find_payment(pretix_event, invoice_id, ext_id)
            if payment is None:
                return _missing_payment_outcome(
                    pretix_event, find_payment, event_type, data, invoice_id, ext_id
                )

            mismatch = _verify_payment_bindings(payment, event_type, data, pretix_event)
            if mismatch is not None:
                logger.warning("Paymos webhook rejected due to %s for %s", mismatch, event_type)
                return {
                    "handled": False,
                    "action": "binding_mismatch",
                    "reason": mismatch,
                    "event_type": event_type,
                }

            info = _get_info_dict(payment)
            if _has_processed_event(info, event_id):
                return {"handled": True, "action": "duplicate_event", "event_type": event_type}

            # Check terminal state BEFORE mutating info["status"] so late events never corrupt terminal payments.
            current_state = getattr(payment, "state", None)
            if current_state in (
                OrderPaymentStates.PAYMENT_STATE_CONFIRMED,
                OrderPaymentStates.PAYMENT_STATE_REFUNDED,
                OrderPaymentStates.PAYMENT_STATE_CANCELED,
                OrderPaymentStates.PAYMENT_STATE_FAILED,
            ):
                _record_processed_event(info, event_id)
                payment.info_data = info
                _save_model(payment, update_fields=["info"])
                return {"handled": True, "action": "ignored_terminal_payment", "event_type": event_type}

            target_status = "underpaid" if event_type == "invoice.underpaid" else "expired"
            info["status"] = target_status
            _record_processed_event(info, event_id)
            payment.info_data = info
            _save_model(payment, update_fields=["info"])

            fail_fn = getattr(payment, "fail", None)
            if callable(fail_fn):
                fail_fn(log_data={"event_id": event_id, "reason": event_type})
            else:
                payment.state = OrderPaymentStates.PAYMENT_STATE_FAILED
                _save_model(payment, update_fields=["state"])
            action_name = "payment_underpaid" if target_status == "underpaid" else "payment_expired"
            return {"handled": True, "action": action_name, "event_type": event_type}

        if event_type == "invoice.cancelled":
            if not _has_strict_bool_is_test(data):
                logger.warning("Paymos webhook rejected due to invalid_is_test for invoice.cancelled")
                return {
                    "handled": False,
                    "action": "invalid_payload",
                    "reason": "invalid_is_test",
                    "event_type": event_type,
                }
            invoice_id, ext_id = _extract_invoice_identifiers(data)
            payment = find_payment(pretix_event, invoice_id, ext_id)
            if payment is None:
                return _missing_payment_outcome(
                    pretix_event, find_payment, event_type, data, invoice_id, ext_id
                )

            mismatch = _verify_payment_bindings(payment, event_type, data, pretix_event)
            if mismatch is not None:
                logger.warning("Paymos webhook rejected due to %s for invoice.cancelled", mismatch)
                return {
                    "handled": False,
                    "action": "binding_mismatch",
                    "reason": mismatch,
                    "event_type": event_type,
                }

            info = _get_info_dict(payment)
            if _has_processed_event(info, event_id):
                return {"handled": True, "action": "duplicate_event", "event_type": event_type}

            current_state = getattr(payment, "state", None)
            if current_state in (
                OrderPaymentStates.PAYMENT_STATE_CONFIRMED,
                OrderPaymentStates.PAYMENT_STATE_REFUNDED,
                OrderPaymentStates.PAYMENT_STATE_FAILED,
                OrderPaymentStates.PAYMENT_STATE_CANCELED,
            ):
                _record_processed_event(info, event_id)
                payment.info_data = info
                _save_model(payment, update_fields=["info"])
                return {"handled": True, "action": "ignored_terminal_payment", "event_type": event_type}

            info["status"] = "cancelled"
            _record_processed_event(info, event_id)
            payment.info_data = info
            payment.state = OrderPaymentStates.PAYMENT_STATE_CANCELED
            _save_model(payment, update_fields=["info", "state"])
            return {"handled": True, "action": "payment_canceled", "event_type": event_type}

        if event_type == "invoice.paid_late":
            if not _has_strict_bool_is_test(data):
                logger.warning("Paymos webhook rejected due to invalid_is_test for invoice.paid_late")
                return {
                    "handled": False,
                    "action": "invalid_payload",
                    "reason": "invalid_is_test",
                    "event_type": event_type,
                }
            invoice_id, ext_id = _extract_invoice_identifiers(data)
            payment = find_payment(pretix_event, invoice_id, ext_id)
            if payment is None:
                return _missing_payment_outcome(
                    pretix_event, find_payment, event_type, data, invoice_id, ext_id
                )

            mismatch = _verify_payment_bindings(payment, event_type, data, pretix_event)
            if mismatch is not None:
                logger.warning("Paymos webhook rejected due to %s for invoice.paid_late", mismatch)
                return {
                    "handled": False,
                    "action": "binding_mismatch",
                    "reason": mismatch,
                    "event_type": event_type,
                }

            info = _get_info_dict(payment)
            if _has_processed_event(info, event_id):
                return {"handled": True, "action": "duplicate_event", "event_type": event_type}

            # Additive observed late-payment fact: NEVER change payment.state automatically.
            raw_paid_late_at = data.get("paid_late_at")
            if (
                isinstance(raw_paid_late_at, int)
                and not isinstance(raw_paid_late_at, bool)
                and raw_paid_late_at > 0
            ):
                info["paid_late_at"] = raw_paid_late_at
            elif isinstance(occurred_at, int) and not isinstance(occurred_at, bool) and occurred_at > 0:
                info["paid_late_at"] = occurred_at
            else:
                info["paid_late_at"] = True
            _record_processed_event(info, event_id)
            payment.info_data = info
            _save_model(payment, update_fields=["info"])
            order = getattr(payment, "order", None)
            if order is not None:
                _log_order_action(
                    order,
                    "pretix_paymos.invoice.paid_late",
                    {"event_id": event_id, "invoice_id": invoice_id or info.get("invoice_id")},
                )
            return {"handled": True, "action": "payment_paid_late_recorded", "event_type": event_type}

        if event_type == "withdrawal.completed" and _is_refund_withdrawal_event(data):
            if not _has_strict_bool_is_test(data):
                logger.warning("Paymos webhook rejected due to invalid_is_test for withdrawal.completed")
                return {
                    "handled": False,
                    "action": "invalid_payload",
                    "reason": "invalid_is_test",
                    "event_type": event_type,
                }
            raw_wdr = data.get("withdrawal_id")
            withdrawal_id = raw_wdr.strip() if isinstance(raw_wdr, str) and raw_wdr.strip() else None
            raw_inv = data.get("invoice_id")
            invoice_id = raw_inv.strip() if isinstance(raw_inv, str) and raw_inv.strip() else None
            raw_ext = data.get("external_order_id")
            ext_id = raw_ext.strip() if isinstance(raw_ext, str) and raw_ext.strip() else None

            refund = find_refund(pretix_event, withdrawal_id, invoice_id, ext_id)
            if refund is None:
                missing_action = _classify_missing_refund(
                    pretix_event, find_payment, invoice_id, ext_id, data
                )
                if missing_action == "refund_not_found":
                    return {"handled": False, "action": "refund_not_found", "event_type": event_type}
                return {
                    "handled": True,
                    "action": missing_action,
                    "event_type": event_type,
                }

            mismatch = _verify_refund_bindings(refund, event_type, data, pretix_event)
            if mismatch is not None:
                logger.warning("Paymos webhook rejected due to %s for withdrawal.completed", mismatch)
                return {
                    "handled": False,
                    "action": "binding_mismatch",
                    "reason": mismatch,
                    "event_type": event_type,
                }

            info = _get_info_dict(refund)
            if _has_processed_event(info, event_id):
                return {"handled": True, "action": "duplicate_event", "event_type": event_type}

            if getattr(refund, "state", None) in (
                OrderRefundStates.REFUND_STATE_FAILED,
                OrderRefundStates.REFUND_STATE_CANCELED,
            ):
                _record_processed_event(info, event_id)
                refund.info_data = info
                _save_model(refund, update_fields=["info"])
                return {"handled": True, "action": "ignored_terminal_refund", "event_type": event_type}

            info["status"] = "completed"
            if withdrawal_id and not info.get("withdrawal_id"):
                info["withdrawal_id"] = withdrawal_id
            if invoice_id and not info.get("invoice_id"):
                info["invoice_id"] = invoice_id
            _record_processed_event(info, event_id)
            refund.info_data = info

            if getattr(refund, "state", None) == OrderRefundStates.REFUND_STATE_DONE:
                _save_model(refund, update_fields=["info"])
                return {"handled": True, "action": "refund_already_done", "event_type": event_type}

            _save_model(refund, update_fields=["info"])
            done_fn = getattr(refund, "done", None)
            if callable(done_fn):
                done_fn()
            else:
                refund.state = OrderRefundStates.REFUND_STATE_DONE
                _save_model(refund, update_fields=["state"])
            return {"handled": True, "action": "refund_completed", "event_type": event_type}

        if event_type in ("withdrawal.failed", "withdrawal.cancelled") and _is_refund_withdrawal_event(data):
            if not _has_strict_bool_is_test(data):
                logger.warning("Paymos webhook rejected due to invalid_is_test for %s", event_type)
                return {
                    "handled": False,
                    "action": "invalid_payload",
                    "reason": "invalid_is_test",
                    "event_type": event_type,
                }
            raw_wdr = data.get("withdrawal_id")
            withdrawal_id = raw_wdr.strip() if isinstance(raw_wdr, str) and raw_wdr.strip() else None
            raw_inv = data.get("invoice_id")
            invoice_id = raw_inv.strip() if isinstance(raw_inv, str) and raw_inv.strip() else None
            raw_ext = data.get("external_order_id")
            ext_id = raw_ext.strip() if isinstance(raw_ext, str) and raw_ext.strip() else None

            refund = find_refund(pretix_event, withdrawal_id, invoice_id, ext_id)
            if refund is None:
                missing_action = _classify_missing_refund(
                    pretix_event, find_payment, invoice_id, ext_id, data
                )
                if missing_action == "refund_not_found":
                    return {"handled": False, "action": "refund_not_found", "event_type": event_type}
                return {
                    "handled": True,
                    "action": missing_action,
                    "event_type": event_type,
                }

            mismatch = _verify_refund_bindings(refund, event_type, data, pretix_event)
            if mismatch is not None:
                logger.warning("Paymos webhook rejected due to %s for %s", mismatch, event_type)
                return {
                    "handled": False,
                    "action": "binding_mismatch",
                    "reason": mismatch,
                    "event_type": event_type,
                }

            info = _get_info_dict(refund)
            if _has_processed_event(info, event_id):
                return {"handled": True, "action": "duplicate_event", "event_type": event_type}

            # Check terminal state BEFORE mutating info["status"].
            if getattr(refund, "state", None) in (
                OrderRefundStates.REFUND_STATE_DONE,
                OrderRefundStates.REFUND_STATE_FAILED,
                OrderRefundStates.REFUND_STATE_CANCELED,
            ):
                _record_processed_event(info, event_id)
                refund.info_data = info
                _save_model(refund, update_fields=["info"])
                return {"handled": True, "action": "ignored_terminal_refund", "event_type": event_type}

            target_status = "failed" if event_type == "withdrawal.failed" else "cancelled"
            info["status"] = target_status
            _record_processed_event(info, event_id)
            refund.info_data = info
            refund.state = (
                OrderRefundStates.REFUND_STATE_FAILED
                if target_status == "failed"
                else OrderRefundStates.REFUND_STATE_CANCELED
            )
            _save_model(refund, update_fields=["info", "state"])
            return {"handled": True, "action": f"refund_{target_status}", "event_type": event_type}

        if event_type == "withdrawal.completion_rewound" and _is_refund_withdrawal_event(data):
            if not _has_strict_bool_is_test(data):
                logger.warning(
                    "Paymos webhook rejected due to invalid_is_test for withdrawal.completion_rewound"
                )
                return {
                    "handled": False,
                    "action": "invalid_payload",
                    "reason": "invalid_is_test",
                    "event_type": event_type,
                }
            raw_wdr = data.get("withdrawal_id")
            withdrawal_id = raw_wdr.strip() if isinstance(raw_wdr, str) and raw_wdr.strip() else None
            raw_inv = data.get("invoice_id")
            invoice_id = raw_inv.strip() if isinstance(raw_inv, str) and raw_inv.strip() else None
            raw_ext = data.get("external_order_id")
            ext_id = raw_ext.strip() if isinstance(raw_ext, str) and raw_ext.strip() else None

            refund = find_refund(pretix_event, withdrawal_id, invoice_id, ext_id)
            if refund is None:
                missing_action = _classify_missing_refund(
                    pretix_event, find_payment, invoice_id, ext_id, data
                )
                if missing_action == "refund_not_found":
                    return {"handled": False, "action": "refund_not_found", "event_type": event_type}
                return {
                    "handled": True,
                    "action": missing_action,
                    "event_type": event_type,
                }

            mismatch = _verify_refund_bindings(refund, event_type, data, pretix_event)
            if mismatch is not None:
                logger.warning(
                    "Paymos webhook rejected due to %s for withdrawal.completion_rewound", mismatch
                )
                return {
                    "handled": False,
                    "action": "binding_mismatch",
                    "reason": mismatch,
                    "event_type": event_type,
                }

            info = _get_info_dict(refund)
            if _has_processed_event(info, event_id):
                return {"handled": True, "action": "duplicate_event", "event_type": event_type}

            # Record rewound/signed state in info_data without marking refund done.
            info["status"] = "signed"
            info["completion_rewound"] = True
            _record_processed_event(info, event_id)
            refund.info_data = info
            _save_model(refund, update_fields=["info"])
            return {"handled": True, "action": "refund_completion_rewound", "event_type": event_type}

        return {"handled": True, "action": "acknowledged", "event_type": event_type}


@_method_decorator(_csrf_exempt, name="dispatch")
class PaymosWebhookView(_BaseView):
    """CSRF-exempt pretix view verifying and processing signed Paymos webhooks."""

    csrf_exempt = True
    http_method_names = ["post"]

    webhook_secret: str | None = None
    previous_webhook_secret: str | None = None
    tolerance_seconds: int | None = None
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES
    now_seconds: int | Callable[[], int] | None = None
    deduplicator: WebhookDeduplicationStore | None = None
    payment_finder: Callable[[Any, str | None, str | None], Any] | None = None
    refund_finder: Callable[[Any, str | None, str | None, str | None], Any] | None = None

    def http_method_not_allowed(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        del request, args, kwargs
        return _problem_response(
            405,
            "method_not_allowed",
            "Only POST requests are accepted.",
            extra_headers={"Allow": "POST"},
        )

    def _read_bounded_body(self, request: Any, max_bytes: int) -> tuple[bytes | None, Any | None]:
        content_length_raw = _get_header(request, "Content-Length")
        if content_length_raw is not None:
            stripped_len = content_length_raw.strip()
            if stripped_len:
                if not (stripped_len.isascii() and stripped_len.isdigit()):
                    return None, _problem_response(
                        400,
                        "invalid_content_length",
                        "Content-Length header must be a non-negative integer.",
                    )
                significant = stripped_len.lstrip("0") or "0"
                if len(significant) > _MAX_CONTENT_LENGTH_SIGNIFICANT_DIGITS or int(significant) > max_bytes:
                    return None, _problem_response(
                        413,
                        "payload_too_large",
                        "Webhook request body exceeds maximum allowed size.",
                    )

        # Prefer bounded streaming request.read(max_bytes + 1) when available and unread
        # so chunked transfers exceeding 1 MiB never buffer unbounded payloads in memory.
        read_fn = getattr(request, "read", None)
        read_started = bool(getattr(request, "_read_started", False))
        try:
            if callable(read_fn) and not read_started:
                raw_body = read_fn(max_bytes + 1)
            else:
                raw_body = request.body
        except _RequestDataTooBig:
            return None, _problem_response(
                413,
                "payload_too_large",
                "Webhook request body exceeds maximum allowed size.",
            )

        if not isinstance(raw_body, (bytes, bytearray, memoryview)):
            return None, _problem_response(
                400,
                "invalid_body",
                "Webhook request body must be raw bytes.",
            )

        raw_bytes = bytes(raw_body)
        if len(raw_bytes) > max_bytes:
            return None, _problem_response(
                413,
                "payload_too_large",
                "Webhook request body exceeds maximum allowed size.",
            )
        return raw_bytes, None

    def post(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        max_bytes = self.max_body_bytes
        if (
            isinstance(max_bytes, bool)
            or not isinstance(max_bytes, int)
            or max_bytes < 1
            or max_bytes > DEFAULT_MAX_WEBHOOK_BODY_BYTES
        ):
            return _server_config_error("max_body_bytes must be between 1 and 1048576")

        raw_bytes, body_err = self._read_bounded_body(request, max_bytes)
        if body_err is not None:
            return body_err
        assert raw_bytes is not None

        pretix_event = getattr(request, "event", None)

        secret = (
            self.webhook_secret
            if self.webhook_secret is not None
            else _read_event_setting(pretix_event, "webhook_secret")
        )
        previous_secret = (
            self.previous_webhook_secret
            if self.previous_webhook_secret is not None
            else _read_event_setting(pretix_event, "previous_webhook_secret")
        )
        if isinstance(previous_secret, str) and not previous_secret.strip():
            previous_secret = None

        raw_tolerance = (
            self.tolerance_seconds
            if self.tolerance_seconds is not None
            else _read_event_setting(
                pretix_event,
                "webhook_tolerance_seconds",
                DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
            )
        )
        if raw_tolerance is None or (isinstance(raw_tolerance, str) and not raw_tolerance.strip()):
            tolerance: Any = DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        elif isinstance(raw_tolerance, str):
            stripped_tol = raw_tolerance.strip()
            if stripped_tol.isascii() and stripped_tol.isdigit() and len(stripped_tol) <= _MAX_TOLERANCE_DIGITS:
                tolerance = int(stripped_tol)
            else:
                return _server_config_error("webhook_tolerance_seconds is malformed")
        else:
            tolerance = raw_tolerance

        if not isinstance(secret, str) or not secret.strip():
            return _server_config_error("webhook_secret is missing or empty")
        if previous_secret is not None and not isinstance(previous_secret, str):
            return _server_config_error("previous_webhook_secret must be a string")

        cfg_is_test = _configured_env_is_test(pretix_event)
        if cfg_is_test is not None:
            expected_env = KeyEnvironment.SANDBOX if cfg_is_test else KeyEnvironment.LIVE
            primary_secret_env = classify_webhook_secret_environment(secret.strip())
            if primary_secret_env is not None and primary_secret_env != expected_env:
                return _server_config_error("webhook_secret prefix does not match configured api_key environment")
            if isinstance(previous_secret, str) and previous_secret.strip():
                prev_secret_env = classify_webhook_secret_environment(previous_secret.strip())
                if prev_secret_env is not None and prev_secret_env != expected_env:
                    return _server_config_error(
                        "previous_webhook_secret prefix does not match configured api_key environment"
                    )
        if (
            isinstance(tolerance, bool)
            or not isinstance(tolerance, int)
            or not (MIN_WEBHOOK_TOLERANCE_SECONDS <= tolerance <= MAX_WEBHOOK_TOLERANCE_SECONDS)
        ):
            return _server_config_error("webhook tolerance_seconds is outside 0..86400")

        resolved_now: int | None
        if callable(self.now_seconds):
            try:
                resolved_now = self.now_seconds()
            except Exception as exc:
                return _server_config_error(f"now_seconds callback raised {type(exc).__name__}")
        else:
            resolved_now = self.now_seconds

        if resolved_now is not None and (
            isinstance(resolved_now, bool)
            or not isinstance(resolved_now, int)
            or not (1 <= resolved_now <= MAX_UNIX_TIMESTAMP)
        ):
            return _server_config_error("now_seconds resolved outside valid Unix bounds")

        signature_header = _get_header(request, WEBHOOK_SIGNATURE_HEADER)
        verification = verify_webhook_signature_detailed(
            raw_bytes,
            signature_header,
            secret.strip(),
            previous_secret=previous_secret.strip() if isinstance(previous_secret, str) else None,
            tolerance_seconds=tolerance,
            now_seconds=resolved_now,
        )
        if not verification.valid:
            if verification.reason in _SERVER_MISCONFIG_REASONS:
                logger.error(
                    "Paymos pretix webhook endpoint misconfigured (%s)",
                    verification.reason,
                )
            return _invalid_signature_response()

        try:
            body_text = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return _problem_response(400, "invalid_utf8", "Webhook body must be valid UTF-8.")

        json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
        try:
            parsed = strict_json_loads(json_text, max_depth=MAX_WEBHOOK_JSON_DEPTH)
        except (json.JSONDecodeError, ValueError, RecursionError):
            return _problem_response(400, "invalid_json", "Webhook body must be valid JSON.")

        try:
            event_payload = validate_webhook_envelope(parsed, require_known_event_type=False)
        except WebhookPayloadError:
            return _problem_response(
                400,
                "invalid_payload",
                "Webhook payload must match the Paymos event envelope.",
            )

        event_id = str(event_payload["event_id"])
        scoped_key = f"{_event_scope_key(pretix_event)}:{event_id}"
        dedup = self.deduplicator if self.deduplicator is not None else _DEFAULT_DEDUPLICATOR
        try_acquire = getattr(dedup, "try_acquire", None)
        if callable(try_acquire):
            acquired = bool(try_acquire(scoped_key))
            if not acquired:
                return _json_ok_response({"received": True, "duplicate": True})
        else:
            if dedup.seen(scoped_key):
                return _json_ok_response({"received": True, "duplicate": True})
            dedup.mark(scoped_key)

        try:
            outcome = process_webhook_event(
                event_payload,
                pretix_event=pretix_event,
                payment_finder=self.payment_finder,
                refund_finder=self.refund_finder,
            )
        except Exception as exc:
            dedup.unmark(scoped_key)
            logger.error(
                "Paymos pretix webhook handler raised %s for event_type=%s: %s",
                type(exc).__name__,
                sanitize_for_display(str(event_payload.get("event_type") or "unknown")),
                redact_secrets(type(exc).__name__),
            )
            return _problem_response(
                500,
                "webhook_handler_error",
                "Webhook processing failed.",
            )

        if outcome.get("handled") is False and outcome.get("reason") == "invalid_is_test":
            dedup.unmark(scoped_key)
            return _problem_response(
                400,
                "invalid_payload",
                "Webhook data.is_test must be an explicit boolean.",
            )

        # Unmark transient not_found outcomes and return retryable 503 so Paymos retries after DB commit.
        if outcome.get("handled") is False and outcome.get("action") in (
            "payment_not_found",
            "refund_not_found",
        ):
            dedup.unmark(scoped_key)
            not_found_action = str(outcome["action"])
            return _problem_response(
                503,
                not_found_action,
                "Matching payment or refund record is not yet available; retry delivery.",
            )

        is_dup = outcome.get("action") == "duplicate_event"
        return _json_ok_response(
            {
                "received": True,
                "duplicate": is_dup,
                "action": outcome.get("action", "acknowledged"),
            }
        )


paymos_webhook_view = _csrf_exempt(PaymosWebhookView.as_view())
