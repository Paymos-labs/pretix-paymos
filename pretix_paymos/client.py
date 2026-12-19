"""Zero-dependency stdlib HTTP/HTTPS client for the Paymos Merchant API v1.

Security & reliability guarantees:
- Single locked production API origin ``https://api.paymos.io`` (both Live and
  Sandbox use the same origin; loopback ``http://127.0.0.1:<port>`` requires
  explicit ``allow_loopback_http=True`` for local tests only).
- NEVER follows HTTP redirects (``3xx`` fails closed immediately so signed
  credentials cannot leave the locked origin).
- TLS 1.2+ with hostname verification enabled via ``ssl.create_default_context()``.
- Monotonic wall-clock deadline enforced across connect, request send, response
  headers, and EVERY streaming response body chunk read (defeats Slowloris
  header stalls and stalled streaming bodies).
- Bounded response size cap (default ``1 MiB``) enforced on ``Content-Length``
  AND during chunked streaming reads.
- Strict route-vs-role/environment validation (``GET /v1/time`` unsigned;
  ``/v1/balances`` & ``/v1/withdrawals*`` require ``rk_*``; ``/v1/invoices*``,
  ``/v1/payment-channels*``, ``/v1/refunds*`` require ``pk_*``; ``/v1/sandbox/*``
  requires ``*_test_*``).
- Strict 8-field allowlist for ``POST /v1/invoices``, required ``reason`` for
  ``POST /v1/invoices/{id}/cancel``, and server-calculated ``POST /v1/refunds``
  requiring ``inv_*`` invoice IDs.
"""

from __future__ import annotations

import http.client
import json
import math
import re
import socket
import ssl
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from email.utils import parsedate_to_datetime
from typing import Any, Protocol
from urllib.parse import urlsplit

from .catalog import (
    API_BASE_URL,
    DEFAULT_MAX_RESPONSE_BYTES,
    DEFAULT_TIMEOUT_SECONDS,
    INVOICE_CREATE_ALLOWED_FIELDS,
    INVOICE_STATUSES,
    REFUND_MODES,
    SUPPORTED_CURRENCY_MINOR_UNITS,
    USER_AGENT,
    is_crypto_currency,
    is_deposit_network,
    is_supported_currency,
)
from .checkout_url import (
    encode_path_segment,
    validate_api_base_url,
    validate_api_path,
    validate_hosted_checkout_url,
    validate_invoice_id,
    validate_prefixed_invoice_id,
)
from .problem_details import (
    ProblemDetails,
    parse_problem_details_or_fallback,
)
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
    validate_credential_pair,
)
from .signing import (
    canonicalize_query,
    is_unsigned_route,
    sign_request,
    utf16_len,
    validate_key_for_route,
)

__all__ = (
    "DEFAULT_BASE_DELAY_SECONDS",
    "DEFAULT_MAX_RETRIES",
    "MAX_RETRY_DELAY_SECONDS",
    "MAX_SERVER_TIME_SECONDS",
    "MIN_SERVER_TIME_SECONDS",
    "HttpResponse",
    "HttpTransport",
    "PaymosApiError",
    "PaymosClient",
    "PaymosConfigurationError",
    "PaymosError",
    "PaymosRedirectError",
    "PaymosResponseTooLargeError",
    "PaymosTimeoutError",
    "build_invoice_payload",
    "format_amount_for_currency",
    "is_valid_decimal_amount",
    "is_valid_non_negative_decimal_amount",
)

DEFAULT_MAX_RETRIES = 2
DEFAULT_BASE_DELAY_SECONDS = 0.150
MAX_RETRY_DELAY_SECONDS = 30.0
_STREAM_CHUNK_BYTES = 8192

MIN_SERVER_TIME_SECONDS = 1_577_836_800  # 2020-01-01T00:00:00Z
MAX_SERVER_TIME_SECONDS = 4_102_444_800  # 2100-01-01T00:00:00Z

_MAX_INT32 = 2_147_483_647
_MAX_CLIENT_ID_UTF16 = 200
_MAX_PRODUCT_TITLE_SCALARS = 200
_MAX_PRODUCT_DESCRIPTION_SCALARS = 2000
_MAX_CANCEL_REASON_UTF16 = 500
_MAX_REFUND_ORDER_ID_UTF16 = 200
_PRODUCT_ALLOWED_FIELDS = frozenset({"title", "quantity", "unit_amount", "description"})

_ASCII_METHOD_RE = re.compile(r"^[A-Za-z]+\Z", re.ASCII)
_NON_NEGATIVE_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\Z", re.ASCII)
_POSITIVE_DIGIT_RE = re.compile(r"[1-9]", re.ASCII)
_INVOICE_STATUS_SET = frozenset(INVOICE_STATUSES)
_REFUND_MODE_SET = frozenset(REFUND_MODES)


class PaymosError(Exception):
    """Base exception for all ``pretix-paymos`` errors (always secret-redacted)."""

    def __init__(self, message: str, *, secrets: Sequence[str] = ()) -> None:
        super().__init__(redact_secrets(str(message), secrets))


class PaymosConfigurationError(PaymosError):
    """Raised when credentials, origin, route policy, or request arguments are invalid."""


class PaymosTimeoutError(PaymosError):
    """Raised when a Paymos API request exceeds its monotonic wall-clock deadline."""


class PaymosRedirectError(PaymosError):
    """Raised when the upstream endpoint returns an HTTP 3xx redirect (never followed)."""

    def __init__(self, status: int) -> None:
        super().__init__(f"Paymos API rejected unexpected HTTP redirect ({status}).")
        self.status = status


class PaymosResponseTooLargeError(PaymosError):
    """Raised when an upstream HTTP response exceeds ``max_response_bytes``."""


class PaymosApiError(PaymosError):
    """Represents a non-2xx HTTP response returned by the Paymos Merchant API."""

    def __init__(
        self,
        status: int,
        raw_body: str,
        headers: Mapping[str, str] | None = None,
        *,
        secrets: Sequence[str] = (),
    ) -> None:
        self.status = status
        self.headers = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        self.problem: ProblemDetails = parse_problem_details_or_fallback(
            status,
            raw_body,
            secrets=secrets,
        )
        self.code: str | None = self.problem.code
        self.field: str | None = self.problem.field
        self.title: str = self.problem.title
        self.detail: str = self.problem.detail
        self.trace_id: str | None = self.problem.trace_id
        self.errors = self.problem.errors
        super().__init__(self.problem.to_safe_summary(), secrets=secrets)

    @property
    def retry_after_seconds(self) -> int | None:
        seconds = _parse_retry_after_seconds(self.headers)
        return None if seconds is None else math.ceil(seconds)


@dataclass(frozen=True)
class HttpResponse:
    """Transport-level HTTP response."""

    status: int
    body: str
    headers: Mapping[str, str]


class HttpTransport(Protocol):
    def __call__(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
        timeout_seconds: float,
        max_response_bytes: int,
    ) -> HttpResponse: ...


def _parse_retry_after_seconds(headers: Mapping[str, str]) -> float | None:
    value: str | None = None
    for key, raw in headers.items():
        if key.lower() == "retry-after":
            value = str(raw).strip()
            break
    if not value:
        return None
    if value.isascii() and value.isdigit():
        significant = value.lstrip("0") or "0"
        if len(significant) > 10:
            return MAX_RETRY_DELAY_SECONDS
        try:
            return float(int(significant))
        except (ValueError, OverflowError):
            return None
    try:
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, OverflowError):
        return None


def _build_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if hasattr(ssl, "TLSVersion"):
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


_DEFAULT_SSL_CONTEXT = _build_ssl_context()


def _remaining_or_timeout(deadline: float, monotonic: Callable[[], float]) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0.0:
        raise PaymosTimeoutError("Paymos API request exceeded wall-clock deadline.")
    return remaining


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _set_connection_timeout(
    conn: http.client.HTTPConnection,
    remaining: float,
    resp: http.client.HTTPResponse | None = None,
) -> None:
    conn.timeout = remaining
    if conn.sock is not None:
        conn.sock.settimeout(remaining)
    if resp is not None:
        resp_sock = getattr(getattr(getattr(resp, "fp", None), "raw", None), "_sock", None)
        if resp_sock is not None:
            resp_sock.settimeout(remaining)


def _stdlib_http_transport(
    method: str,
    url: str,
    headers: Mapping[str, str],
    body: bytes | None,
    timeout_seconds: float,
    max_response_bytes: int,
    *,
    monotonic: Callable[[], float] = time.monotonic,
) -> HttpResponse:
    """Execute one HTTP/HTTPS request with monotonic wall-clock deadline and zero redirects."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    if not host or scheme not in ("https", "http"):
        raise PaymosConfigurationError("Unsupported request URL scheme or host.")
    port = parsed.port or (443 if scheme == "https" else 80)
    target = parsed.path or "/"
    if parsed.query:
        target = f"{target}?{parsed.query}"

    deadline = monotonic() + timeout_seconds
    conn: http.client.HTTPConnection | None = None
    resp: http.client.HTTPResponse | None = None
    try:
        rem = _remaining_or_timeout(deadline, monotonic)
        if scheme == "https":
            conn = http.client.HTTPSConnection(
                host,
                port=port,
                timeout=rem,
                context=_DEFAULT_SSL_CONTEXT,
            )
        else:
            conn = http.client.HTTPConnection(
                host,
                port=port,
                timeout=rem,
            )

        conn.connect()
        rem = _remaining_or_timeout(deadline, monotonic)
        _set_connection_timeout(conn, rem)

        send_headers = dict(headers)
        if body is not None:
            send_headers["Content-Length"] = str(len(body))
        conn.request(method, target, body=body, headers=send_headers)

        rem = _remaining_or_timeout(deadline, monotonic)
        _set_connection_timeout(conn, rem)
        resp = conn.getresponse()

        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        status = resp.status

        # Never follow redirects; fail closed immediately before reading body.
        if 300 <= status <= 399:
            raise PaymosRedirectError(status)

        # Fail fast if Content-Length exceeds max_response_bytes.
        raw_cl = resp_headers.get("content-length")
        if raw_cl is not None:
            stripped_cl = raw_cl.strip()
            if stripped_cl.isascii() and stripped_cl.isdigit():
                significant = stripped_cl.lstrip("0") or "0"
                if len(significant) > 18 or int(significant) > max_response_bytes:
                    raise PaymosResponseTooLargeError(
                        f"Paymos API response exceeded maximum allowed size of {max_response_bytes} bytes."
                    )

        # Stream response body using read1() (at most one underlying socket recv per
        # iteration) updating BOTH conn.sock and resp.fp.raw._sock (for Connection: close).
        buf = bytearray()
        while True:
            rem = _remaining_or_timeout(deadline, monotonic)
            _set_connection_timeout(conn, rem, resp)
            remaining_bytes = (max_response_bytes + 1) - len(buf)
            to_read = min(_STREAM_CHUNK_BYTES, remaining_bytes)
            chunk = resp.read1(to_read)
            if not chunk:
                break
            buf.extend(chunk)
            if len(buf) > max_response_bytes:
                raise PaymosResponseTooLargeError(
                    f"Paymos API response exceeded maximum allowed size of {max_response_bytes} bytes."
                )
            if monotonic() >= deadline:
                raise PaymosTimeoutError("Paymos API request exceeded wall-clock deadline.")

        try:
            body_text = bytes(buf).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise PaymosError("Paymos API returned non-UTF-8 response bytes.") from exc

        return HttpResponse(status=status, body=body_text, headers=resp_headers)
    except (socket.timeout, TimeoutError) as exc:
        raise PaymosTimeoutError("Paymos API request timed out.") from exc
    finally:
        if resp is not None:
            try:
                resp.close()
            except OSError:
                pass
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def is_valid_non_negative_decimal_amount(value: Any) -> bool:
    """Validate a non-negative decimal string (1..20 integer digits, 0..18 fractional digits)."""
    return isinstance(value, str) and bool(_NON_NEGATIVE_DECIMAL_RE.fullmatch(value))


def is_valid_decimal_amount(value: Any) -> bool:
    """Validate a strictly positive decimal string without surrounding whitespace."""
    return is_valid_non_negative_decimal_amount(value) and bool(_POSITIVE_DIGIT_RE.search(value))


def format_amount_for_currency(amount: Decimal | str | int, currency: str) -> str:
    """Format and validate a positive amount to the exact minor units of ``currency``."""
    if not isinstance(currency, str) or not is_supported_currency(currency.strip().upper()):
        raise PaymosConfigurationError(
            "Unsupported currency: must be one of Paymos's 45 ISO 4217 fiats, "
            "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
        )
    clean_currency = currency.strip().upper()
    minor_units = SUPPORTED_CURRENCY_MINOR_UNITS[clean_currency]

    if isinstance(amount, bool):
        raise PaymosConfigurationError("amount must be a Decimal, str, or int (not bool).")
    if isinstance(amount, str):
        if not amount or amount != amount.strip() or not is_valid_decimal_amount(amount):
            raise PaymosConfigurationError("amount must be a strictly positive decimal string.")
        try:
            dec = Decimal(amount)
        except InvalidOperation as exc:
            raise PaymosConfigurationError("amount is not a valid decimal number.") from exc
    elif isinstance(amount, (Decimal, int)):
        dec = Decimal(amount)
    else:
        raise PaymosConfigurationError("amount must be a Decimal, str, or int.")

    if not dec.is_finite() or dec <= 0:
        raise PaymosConfigurationError("amount must be strictly greater than zero.")

    quant = Decimal(1) if minor_units == 0 else Decimal(1).scaleb(-minor_units)
    # Reject excess precision silently rounding money amounts!
    normalized = dec.normalize()
    exponent = normalized.as_tuple().exponent
    if isinstance(exponent, int) and (-exponent) > minor_units:
        raise PaymosConfigurationError(
            f"amount exceeds maximum {minor_units} decimal places for {clean_currency}."
        )
    formatted = f"{dec.quantize(quant):f}"
    if not is_valid_decimal_amount(formatted):
        raise PaymosConfigurationError("Formatted amount is not a valid positive decimal string.")
    return formatted


def _normalize_invoice_product(item: Any) -> dict[str, Any]:
    if not isinstance(item, Mapping):
        raise PaymosConfigurationError("Each invoice product item must be a mapping.")
    extra_keys = set(item.keys()) - _PRODUCT_ALLOWED_FIELDS
    if extra_keys:
        raise PaymosConfigurationError(
            f"Unexpected invoice product field(s): {', '.join(sorted(str(k) for k in extra_keys))}."
        )

    raw_title = item.get("title")
    if (
        not isinstance(raw_title, str)
        or "\x00" in raw_title
        or contains_lone_surrogate(raw_title)
        or not raw_title.strip()
    ):
        raise PaymosConfigurationError("products[].title must be a non-empty UTF-8 string.")
    clean_title = raw_title.strip()
    if len(clean_title) > _MAX_PRODUCT_TITLE_SCALARS:
        raise PaymosConfigurationError(
            f"products[].title must be at most {_MAX_PRODUCT_TITLE_SCALARS} characters."
        )

    quantity = item.get("quantity")
    if isinstance(quantity, bool) or not isinstance(quantity, int) or not (1 <= quantity <= _MAX_INT32):
        raise PaymosConfigurationError(
            f"products[].quantity must be an integer between 1 and {_MAX_INT32}."
        )

    unit_amount = item.get("unit_amount")
    if not is_valid_non_negative_decimal_amount(unit_amount):
        raise PaymosConfigurationError(
            "products[].unit_amount must be a non-negative decimal string without whitespace."
        )

    serialized: dict[str, Any] = {
        "title": clean_title,
        "quantity": quantity,
        "unit_amount": unit_amount,
    }

    description = item.get("description")
    if description is not None:
        if not isinstance(description, str) or "\x00" in description or contains_lone_surrogate(description):
            raise PaymosConfigurationError("products[].description must be a valid UTF-8 string.")
        if len(description) > _MAX_PRODUCT_DESCRIPTION_SCALARS:
            raise PaymosConfigurationError(
                f"products[].description must be at most {_MAX_PRODUCT_DESCRIPTION_SCALARS} characters."
            )
        serialized["description"] = description

    return serialized


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or "\x00" in value
        or contains_control_char(value)
        or contains_lone_surrogate(value)
    ):
        raise PaymosConfigurationError(f"Parameter '{field_name}' must be a non-empty valid string.")
    return value.strip()


def _optional_str_filter(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    return _require_non_empty_str(value, field_name)


def build_invoice_payload(
    *,
    project_id: str,
    amount: Decimal | str | int,
    currency: str,
    external_order_id: str,
    network: str | None = None,
    customer_fee_percent: int | None = None,
    client_id: str | None = None,
    products: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Validate and assemble a strict 8-field allowlisted ``POST /v1/invoices`` payload.

    Allowed wire keys ONLY:
    ``project_id``, ``amount``, ``currency``, ``external_order_id``,
    ``network``, ``customer_fee_percent``, ``client_id``, ``products``.
    """
    clean_project = _require_non_empty_str(project_id, "project_id")
    clean_currency = _require_non_empty_str(currency, "currency").upper()
    if not is_supported_currency(clean_currency):
        raise PaymosConfigurationError(
            "currency must be one of Paymos's 45 ISO 4217 fiats, "
            "4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT."
        )
    formatted_amount = format_amount_for_currency(amount, clean_currency)

    if (
        not isinstance(external_order_id, str)
        or "\x00" in external_order_id
        or contains_control_char(external_order_id)
        or contains_lone_surrogate(external_order_id)
        or not external_order_id.strip()
        or utf16_len(external_order_id.strip()) > 128
    ):
        raise PaymosConfigurationError(
            "external_order_id must be 1..128 UTF-16 code units without control characters."
        )
    clean_order_id = external_order_id.strip()
    if clean_order_id.lower().startswith("wgt_"):
        raise PaymosConfigurationError(
            "external_order_id must not start with the reserved 'wgt_' prefix."
        )

    body: dict[str, Any] = {
        "project_id": clean_project,
        "amount": formatted_amount,
        "currency": clean_currency,
        "external_order_id": clean_order_id,
    }

    if network is not None and network != "":
        clean_network = _require_non_empty_str(network, "network").upper()
        if not is_crypto_currency(clean_currency):
            raise PaymosConfigurationError(
                "network must be omitted for fiat-priced invoices; it is only valid for crypto currencies."
            )
        if not is_deposit_network(clean_network):
            raise PaymosConfigurationError(
                "network must be one of the 13 supported Paymos deposit networks."
            )
        body["network"] = clean_network

    if customer_fee_percent is not None:
        if (
            isinstance(customer_fee_percent, bool)
            or not isinstance(customer_fee_percent, int)
            or not (0 <= customer_fee_percent <= 100)
        ):
            raise PaymosConfigurationError("customer_fee_percent must be an integer between 0 and 100.")
        body["customer_fee_percent"] = customer_fee_percent

    if client_id is not None and client_id != "":
        if (
            not isinstance(client_id, str)
            or "\x00" in client_id
            or contains_control_char(client_id)
            or contains_lone_surrogate(client_id)
        ):
            raise PaymosConfigurationError("client_id must be a valid UTF-8 string without controls.")
        clean_client_id = client_id.strip()
        if clean_client_id:
            if utf16_len(clean_client_id) > _MAX_CLIENT_ID_UTF16:
                raise PaymosConfigurationError(
                    f"client_id must be at most {_MAX_CLIENT_ID_UTF16} UTF-16 code units."
                )
            body["client_id"] = clean_client_id

    if products is not None:
        if isinstance(products, (str, bytes, bytearray)) or not isinstance(products, Sequence):
            raise PaymosConfigurationError("products must be a sequence of product mappings.")
        if not (1 <= len(products) <= 50):
            raise PaymosConfigurationError("products must contain between 1 and 50 items.")
        body["products"] = [_normalize_invoice_product(item) for item in products]

    # Defense-in-depth assertion against schema drift beyond the strict 8-field allowlist.
    if not set(body.keys()).issubset(INVOICE_CREATE_ALLOWED_FIELDS):
        raise PaymosConfigurationError("Invoice payload exceeded strict 8-field allowlist.")
    return body


def _is_idempotent_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS"}


def _is_retryable_429_method(method: str) -> bool:
    return method in {"GET", "HEAD", "OPTIONS", "POST"}


class PaymosClient:
    """Canonical HMAC-SHA256 client for the Paymos Merchant API v1 (``https://api.paymos.io``)."""

    def __init__(
        self,
        api_key: str,
        api_secret: str,
        *,
        project_id: str | None = None,
        base_url: str = API_BASE_URL,
        allow_loopback_http: bool = False,
        timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        max_retries: int = DEFAULT_MAX_RETRIES,
        base_delay_seconds: float = DEFAULT_BASE_DELAY_SECONDS,
        transport: HttpTransport | None = None,
        clock: Callable[[], float] | None = None,
        monotonic: Callable[[], float] | None = None,
        sleep: Callable[[float], None] | None = None,
    ) -> None:
        try:
            self.key_metadata = validate_credential_pair(api_key, api_secret)
            self.base_url = validate_api_base_url(
                base_url,
                allow_loopback_http=allow_loopback_http,
            )
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=(api_secret,)) from exc

        self._api_key = api_key
        self._api_secret = api_secret

        if project_id is None:
            self.project_id: str | None = None
        else:
            self.project_id = _require_non_empty_str(project_id, "project_id")

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise PaymosConfigurationError("timeout_seconds must be a positive finite number.")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes < 64
        ):
            raise PaymosConfigurationError("max_response_bytes must be an integer >= 64.")
        if isinstance(max_retries, bool) or not isinstance(max_retries, int) or max_retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")
        if (
            isinstance(base_delay_seconds, bool)
            or not isinstance(base_delay_seconds, (int, float))
            or not math.isfinite(base_delay_seconds)
            or base_delay_seconds < 0
        ):
            raise PaymosConfigurationError("base_delay_seconds must be a non-negative finite number.")

        self.timeout_seconds = float(timeout_seconds)
        self.max_response_bytes = max_response_bytes
        self.max_retries = max_retries
        self.base_delay_seconds = float(base_delay_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.time
        self._monotonic: Callable[[], float] = monotonic if monotonic is not None else time.monotonic
        self._sleep: Callable[[float], None] = sleep if sleep is not None else time.sleep
        self._transport: HttpTransport = (
            transport
            if transport is not None
            else (
                lambda m, u, h, b, t, cap: _stdlib_http_transport(
                    m, u, h, b, t, cap, monotonic=self._monotonic
                )
            )
        )
        self._base_origin = urlsplit(self.base_url)

    def __repr__(self) -> str:
        return (
            f"PaymosClient(base_url={self.base_url!r}, "
            f"key={self.key_metadata.masked_key!r}, "
            f"role={self.key_metadata.role.value!r}, "
            f"env={self.key_metadata.environment.value!r})"
        )

    @property
    def api_key(self) -> str:
        return self._api_key

    @property
    def _secrets(self) -> tuple[str, str]:
        return (self._api_key, self._api_secret)

    def request(
        self,
        method: str,
        path: str,
        *,
        query: Mapping[str, Any] | str | None = None,
        payload: Mapping[str, Any] | None = None,
        max_retries: int | None = None,
    ) -> Any:
        """Execute a Paymos Merchant API request (unsigned for ``GET /v1/time``, HMAC-SHA256 signed otherwise)."""
        if not isinstance(method, str) or not _ASCII_METHOD_RE.fullmatch(method):
            raise PaymosConfigurationError("HTTP method must be a non-empty ASCII alphabetic token.")
        upper_method = method.upper()

        try:
            clean_path = validate_api_path(path)
            query_str = canonicalize_query(query)
        except (TypeError, ValueError) as exc:
            raise PaymosConfigurationError(str(exc), secrets=self._secrets) from exc

        unsigned = False
        try:
            if is_unsigned_route(clean_path):
                if upper_method != "GET":
                    raise PaymosConfigurationError("GET /v1/time only supports HTTP GET.")
                unsigned = True
            else:
                validate_key_for_route(self.key_metadata, clean_path)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc), secrets=self._secrets) from exc

        if payload is None:
            body_bytes: bytes | None = None
        else:
            if not isinstance(payload, Mapping):
                raise PaymosConfigurationError("Request payload must be a JSON object mapping or None.")
            try:
                body_text = json.dumps(
                    payload,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                )
                body_bytes = body_text.encode("utf-8")
            except (TypeError, ValueError, UnicodeEncodeError) as exc:
                raise PaymosConfigurationError(
                    "Request payload could not be serialized to strict JSON.",
                    secrets=self._secrets,
                ) from exc

        url = f"{self.base_url}{clean_path}{query_str}"
        parsed_target = urlsplit(url)
        if (
            parsed_target.scheme != self._base_origin.scheme
            or parsed_target.netloc != self._base_origin.netloc
        ):
            raise PaymosConfigurationError("Constructed request URL does not match configured origin.")

        retries = self.max_retries if max_retries is None else max_retries
        if isinstance(retries, bool) or not isinstance(retries, int) or retries < 0:
            raise PaymosConfigurationError("max_retries must be a non-negative integer.")

        overall_deadline = self._monotonic() + self.timeout_seconds

        for attempt in range(retries + 1):
            remaining = overall_deadline - self._monotonic()
            if remaining <= 0.0:
                raise PaymosTimeoutError("Paymos API request exceeded overall wall-clock deadline.")

            headers: dict[str, str] = {
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            }
            if not unsigned:
                timestamp = int(self._clock())
                try:
                    signed = sign_request(
                        api_key=self._api_key,
                        api_secret=self._api_secret,
                        timestamp=timestamp,
                        method=upper_method,
                        path=clean_path,
                        query=query_str,
                        body=body_bytes if body_bytes is not None else b"",
                    )
                except (TypeError, ValueError) as exc:
                    raise PaymosConfigurationError(str(exc), secrets=self._secrets) from exc
                headers.update(signed.headers)

            if body_bytes is not None:
                headers["Content-Type"] = "application/json"

            try:
                response = self._transport(
                    upper_method,
                    url,
                    headers,
                    body_bytes,
                    remaining,
                    self.max_response_bytes,
                )
            except (PaymosRedirectError, PaymosResponseTooLargeError, PaymosConfigurationError):
                raise
            except (PaymosTimeoutError, OSError, http.client.HTTPException) as exc:
                if attempt < retries and _is_idempotent_method(upper_method):
                    rem_after = overall_deadline - self._monotonic()
                    delay = min(self.base_delay_seconds * (2**attempt), MAX_RETRY_DELAY_SECONDS)
                    if rem_after > 0.0 and delay < rem_after:
                        if delay > 0:
                            self._sleep(delay)
                        continue
                if isinstance(exc, PaymosTimeoutError):
                    raise
                raise PaymosError(f"Paymos API transport failure: {type(exc).__name__}", secrets=self._secrets) from exc

            if 300 <= response.status <= 399:
                raise PaymosRedirectError(response.status)

            should_retry = (
                response.status == 429 and _is_retryable_429_method(upper_method)
            ) or (500 <= response.status <= 599 and _is_idempotent_method(upper_method))

            if attempt < retries and should_retry:
                rem_after = overall_deadline - self._monotonic()
                retry_after = _parse_retry_after_seconds(response.headers)
                backoff = self.base_delay_seconds * (2**attempt)
                delay = min(max(backoff, retry_after or 0.0), MAX_RETRY_DELAY_SECONDS)
                if rem_after > 0.0 and delay < rem_after:
                    if delay > 0:
                        self._sleep(delay)
                    continue

            if not (200 <= response.status < 300):
                raise PaymosApiError(
                    response.status,
                    response.body,
                    response.headers,
                    secrets=self._secrets,
                )

            if not response.body or not response.body.strip():
                return {}

            try:
                return json.loads(response.body, parse_constant=_reject_json_constant)
            except (json.JSONDecodeError, ValueError, RecursionError) as exc:
                raise PaymosError("Paymos API returned invalid JSON.") from exc

        raise AssertionError("unreachable")  # pragma: no cover

    @classmethod
    def fetch_server_time(
        cls,
        *,
        base_url: str = API_BASE_URL,
        allow_loopback_http: bool = False,
        timeout_seconds: float = 10.0,
        max_response_bytes: int = 16 * 1024,
        transport: HttpTransport | None = None,
        monotonic: Callable[[], float] | None = None,
    ) -> int:
        """Call unsigned ``GET /v1/time`` without any API credentials and return validated ``server_time``."""
        try:
            clean_base = validate_api_base_url(base_url, allow_loopback_http=allow_loopback_http)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        mono = monotonic if monotonic is not None else time.monotonic
        call_transport = (
            transport
            if transport is not None
            else (lambda m, u, h, b, t, cap: _stdlib_http_transport(m, u, h, b, t, cap, monotonic=mono))
        )
        url = f"{clean_base}/v1/time"
        headers = {
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        response = call_transport("GET", url, headers, None, float(timeout_seconds), int(max_response_bytes))
        if 300 <= response.status <= 399:
            raise PaymosRedirectError(response.status)
        if response.status != 200:
            raise PaymosApiError(response.status, response.body, response.headers)
        try:
            data = json.loads(response.body, parse_constant=_reject_json_constant)
        except (json.JSONDecodeError, ValueError, RecursionError) as exc:
            raise PaymosError("Paymos /v1/time returned invalid JSON.") from exc
        if not isinstance(data, dict):
            raise PaymosError("Paymos /v1/time response must be a JSON object.")
        server_time = data.get("server_time")
        if (
            isinstance(server_time, bool)
            or not isinstance(server_time, int)
            or not (MIN_SERVER_TIME_SECONDS <= server_time <= MAX_SERVER_TIME_SECONDS)
        ):
            raise PaymosError("Paymos /v1/time returned an invalid or out-of-bounds server_time.")
        return server_time

    def get_time(self) -> dict[str, Any]:
        """Fetch Paymos server Unix time via unsigned ``GET /v1/time``."""
        result = self.request("GET", "/v1/time")
        if not isinstance(result, dict):
            raise PaymosError("Paymos /v1/time response must be a JSON object.")
        server_time = result.get("server_time")
        if (
            isinstance(server_time, bool)
            or not isinstance(server_time, int)
            or not (MIN_SERVER_TIME_SECONDS <= server_time <= MAX_SERVER_TIME_SECONDS)
        ):
            raise PaymosError("Paymos /v1/time returned an invalid or out-of-bounds server_time.")
        return result

    def create_invoice(
        self,
        *,
        amount: Decimal | str | int,
        currency: str,
        external_order_id: str,
        project_id: str | None = None,
        network: str | None = None,
        customer_fee_percent: int | None = None,
        client_id: str | None = None,
        products: Sequence[Mapping[str, Any]] | None = None,
        validate_checkout_url: bool = True,
    ) -> dict[str, Any]:
        """Create an invoice via ``POST /v1/invoices`` using the strict 8-field allowlist."""
        resolved_project = project_id if project_id is not None else self.project_id
        if resolved_project is None:
            raise PaymosConfigurationError("project_id is required to create an invoice.")
        body = build_invoice_payload(
            project_id=resolved_project,
            amount=amount,
            currency=currency,
            external_order_id=external_order_id,
            network=network,
            customer_fee_percent=customer_fee_percent,
            client_id=client_id,
            products=products,
        )
        result = self.request("POST", "/v1/invoices", payload=body)
        if not isinstance(result, dict):
            raise PaymosError("Paymos POST /v1/invoices response must be a JSON object.")
        if validate_checkout_url:
            payment_url = result.get("payment_url")
            if not isinstance(payment_url, str):
                raise PaymosError("Paymos POST /v1/invoices response is missing payment_url.")
            try:
                validate_hosted_checkout_url(payment_url)
            except ValueError as exc:
                raise PaymosError(
                    "Paymos POST /v1/invoices returned a payment_url outside the Hosted Checkout allowlist."
                ) from exc
        return result

    def get_invoice(self, invoice_id: str) -> dict[str, Any]:
        """Fetch an invoice via ``GET /v1/invoices/{id}``."""
        try:
            clean_id = validate_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        result = self.request("GET", f"/v1/invoices/{encode_path_segment(clean_id)}")
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/invoices/{id} response must be a JSON object.")
        return result

    def list_invoices(
        self,
        *,
        project_id: str | None = None,
        limit: int | None = None,
        cursor: str | None = None,
        status: str | Sequence[str] | None = None,
        external_order_id: str | None = None,
        created_from: int | None = None,
        created_to: int | None = None,
    ) -> dict[str, Any]:
        """List invoices via ``GET /v1/invoices``."""
        filters: dict[str, Any] = {}
        clean_project = _optional_str_filter(project_id, "project_id")
        if clean_project is not None:
            filters["project_id"] = clean_project
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
                raise PaymosConfigurationError("limit must be an integer between 1 and 100.")
            filters["limit"] = limit
        clean_cursor = _optional_str_filter(cursor, "cursor")
        if clean_cursor is not None:
            filters["cursor"] = clean_cursor
        if status is not None:
            if isinstance(status, str):
                clean_status = _require_non_empty_str(status, "status")
                if clean_status not in _INVOICE_STATUS_SET:
                    raise PaymosConfigurationError(f"Invalid invoice status filter: {clean_status!r}.")
                filters["status"] = clean_status
            elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
                if not status:
                    raise PaymosConfigurationError("status sequence cannot be empty.")
                cleaned_statuses: list[str] = []
                for item in status:
                    cs = _require_non_empty_str(item, "status")
                    if cs not in _INVOICE_STATUS_SET:
                        raise PaymosConfigurationError(f"Invalid invoice status filter: {cs!r}.")
                    cleaned_statuses.append(cs)
                filters["status"] = cleaned_statuses
            else:
                raise PaymosConfigurationError("status must be a string or sequence of strings.")
        clean_order = _optional_str_filter(external_order_id, "external_order_id")
        if clean_order is not None:
            filters["external_order_id"] = clean_order
        if created_from is not None:
            if isinstance(created_from, bool) or not isinstance(created_from, int) or created_from < 0:
                raise PaymosConfigurationError("created_from must be a non-negative integer.")
            filters["created_from"] = created_from
        if created_to is not None:
            if isinstance(created_to, bool) or not isinstance(created_to, int) or created_to < 0:
                raise PaymosConfigurationError("created_to must be a non-negative integer.")
            filters["created_to"] = created_to
        result = self.request("GET", "/v1/invoices", query=filters)
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/invoices response must be a JSON object.")
        return result

    def cancel_invoice(self, invoice_id: str, reason: str) -> dict[str, Any]:
        """Cancel an invoice via ``POST /v1/invoices/{id}/cancel`` with required ``{"reason": ...}``."""
        try:
            clean_id = validate_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        if (
            not isinstance(reason, str)
            or "\x00" in reason
            or contains_lone_surrogate(reason)
            or not reason.strip()
            or utf16_len(reason.strip()) > _MAX_CANCEL_REASON_UTF16
        ):
            raise PaymosConfigurationError(
                f"reason is required and must be 1..{_MAX_CANCEL_REASON_UTF16} UTF-16 code units."
            )
        result = self.request(
            "POST",
            f"/v1/invoices/{encode_path_segment(clean_id)}/cancel",
            payload={"reason": reason.strip()},
        )
        if not isinstance(result, dict):
            raise PaymosError("Paymos POST /v1/invoices/{id}/cancel response must be a JSON object.")
        return result

    def create_refund(
        self,
        *,
        invoice_id: str,
        external_order_id: str,
        mode: str = "full",
    ) -> dict[str, Any]:
        """Create a server-calculated refund via ``POST /v1/refunds`` requiring an ``inv_*`` invoice ID."""
        try:
            clean_invoice_id = validate_prefixed_invoice_id(invoice_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc

        if not isinstance(mode, str) or mode not in _REFUND_MODE_SET:
            raise PaymosConfigurationError("mode must be 'full' or 'overpayment'.")

        if (
            not isinstance(external_order_id, str)
            or "\x00" in external_order_id
            or contains_control_char(external_order_id)
            or contains_lone_surrogate(external_order_id)
            or not external_order_id.strip()
            or utf16_len(external_order_id.strip()) > _MAX_REFUND_ORDER_ID_UTF16
        ):
            raise PaymosConfigurationError(
                f"external_order_id is required and must be 1..{_MAX_REFUND_ORDER_ID_UTF16} UTF-16 code units."
            )

        result = self.request(
            "POST",
            "/v1/refunds",
            payload={
                "invoice_id": clean_invoice_id,
                "mode": mode,
                "external_order_id": external_order_id.strip(),
            },
        )
        if not isinstance(result, dict):
            raise PaymosError("Paymos POST /v1/refunds response must be a JSON object.")
        return result

    def get_refund(self, refund_id: str) -> dict[str, Any]:
        """Fetch a refund by withdrawal ID via ``GET /v1/refunds/{id}``."""
        try:
            clean_id = validate_invoice_id(refund_id)
        except ValueError as exc:
            raise PaymosConfigurationError(str(exc)) from exc
        result = self.request("GET", f"/v1/refunds/{encode_path_segment(clean_id)}")
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/refunds/{id} response must be a JSON object.")
        return result

    def list_refunds(
        self,
        *,
        invoice_id: str | None = None,
        status: str | Sequence[str] | None = None,
        created_from: str | None = None,
        created_to: str | None = None,
        cursor: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        """List refunds via ``GET /v1/refunds``."""
        filters: dict[str, Any] = {}
        clean_invoice_id = _optional_str_filter(invoice_id, "invoice_id")
        if clean_invoice_id is not None:
            filters["invoice_id"] = clean_invoice_id
        if status is not None:
            if isinstance(status, str):
                filters["status"] = _require_non_empty_str(status, "status")
            elif isinstance(status, Sequence) and not isinstance(status, (bytes, bytearray)):
                if not status:
                    raise PaymosConfigurationError("status sequence cannot be empty.")
                filters["status"] = [_require_non_empty_str(item, "status") for item in status]
            else:
                raise PaymosConfigurationError("status must be a string or sequence of strings.")
        clean_from = _optional_str_filter(created_from, "created_from")
        if clean_from is not None:
            filters["created_from"] = clean_from
        clean_to = _optional_str_filter(created_to, "created_to")
        if clean_to is not None:
            filters["created_to"] = clean_to
        clean_cursor = _optional_str_filter(cursor, "cursor")
        if clean_cursor is not None:
            filters["cursor"] = clean_cursor
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or not (1 <= limit <= 100):
                raise PaymosConfigurationError("limit must be an integer between 1 and 100.")
            filters["limit"] = limit
        result = self.request("GET", "/v1/refunds", query=filters)
        if not isinstance(result, dict):
            raise PaymosError("Paymos GET /v1/refunds response must be a JSON object.")
        return result
