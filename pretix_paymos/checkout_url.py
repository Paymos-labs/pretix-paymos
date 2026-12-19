"""Strict Hosted Checkout URL allowlist, locked API origin validator, and API path validator."""

from __future__ import annotations

import re
from urllib.parse import quote, unquote, urlsplit

from .catalog import (
    API_BASE_URL,
    CHECKOUT_HOSTS,
    CHECKOUT_INVOICE_PREFIX,
    PAY_INVOICE_PREFIX,
)
from .redactor import (
    MAX_DECODE_PASSES,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
)

__all__ = (
    "MAX_URL_LENGTH",
    "build_hosted_checkout_url",
    "encode_path_segment",
    "inspect_multi_pass_percent",
    "is_valid_hosted_checkout_url",
    "rfc3986_encode",
    "validate_api_base_url",
    "validate_api_path",
    "validate_hosted_checkout_url",
    "validate_invoice_id",
    "validate_prefixed_invoice_id",
)

MAX_URL_LENGTH = 2048

_CHECKOUT_URL_RE = re.compile(
    r"^https://(?:checkout\.paymos\.io/invoice|pay\.paymos\.io/i)/([A-Za-z0-9_-]{1,128})\Z",
    re.ASCII,
)
_INVOICE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z", re.ASCII)
_PREFIXED_INVOICE_ID_RE = re.compile(r"^inv_[A-Za-z0-9_-]{1,124}\Z", re.ASCII)
_PRINTABLE_ASCII_PATH_RE = re.compile(r"^/[\x21-\x7e]*\Z", re.ASCII)
_BAD_PERCENT_ESCAPE_RE = re.compile(r"%(?![0-9A-Fa-f]{2})", re.ASCII)
_ENCODED_FORBIDDEN_PATH_RE = re.compile(
    r"%(?:2e|2f|5c|00|0a|0d|3f|23|0[0-9a-f]|1[0-9a-f]|7f)",
    re.IGNORECASE | re.ASCII,
)
_LOOPBACK_HTTP_RE = re.compile(
    r"^http://(127\.0\.0\.1|localhost|\[::1\]):([1-9][0-9]{0,4})/?\Z",
    re.ASCII,
)
_EMBEDDED_KEY_PREFIXES: tuple[str, ...] = (
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "pk_live_",
    "pk_test_",
    "rs_live_",
    "rs_test_",
    "whsec_",
    "wgt_",
)


def _contains_embedded_key_prefix(text: str) -> bool:
    lower = text.lower()
    return any(prefix in lower for prefix in _EMBEDDED_KEY_PREFIXES)


def _unquote_strict_or_none(value: str) -> str | None:
    try:
        return unquote(value, errors="strict")
    except UnicodeDecodeError:
        return None


def inspect_multi_pass_percent(
    value: str,
    *,
    max_passes: int = MAX_DECODE_PASSES,
) -> tuple[tuple[str, ...], bool]:
    """Decode percent-encoding up to ``max_passes`` rounds, returning ``(passes, exceeded)``.

    ``passes`` always starts with the raw ``value`` and stops once decoding reaches
    a fixed point. Raises ``ValueError`` on malformed percent escapes or invalid UTF-8.
    """
    if not isinstance(value, str):
        raise ValueError("Value must be a string.")
    if contains_lone_surrogate(value):
        raise ValueError("Value must be valid UTF-8.")

    passes: list[str] = [value]
    if "%" not in value:
        return tuple(passes), False

    current = value
    for _ in range(max_passes):
        if _BAD_PERCENT_ESCAPE_RE.search(current):
            raise ValueError("Malformed percent-encoding sequence.")
        decoded = _unquote_strict_or_none(current)
        if decoded is None:
            raise ValueError("Invalid UTF-8 sequence in percent-encoding.")
        if decoded == current:
            return tuple(passes), False
        passes.append(decoded)
        current = decoded

    if "%" in current:
        if _BAD_PERCENT_ESCAPE_RE.search(current):
            raise ValueError("Malformed percent-encoding sequence.")
        probe = _unquote_strict_or_none(current)
        if probe is None:
            raise ValueError("Invalid UTF-8 sequence in percent-encoding.")
        if probe != current:
            return tuple(passes), True

    return tuple(passes), False


def rfc3986_encode(value: str) -> str:
    """RFC 3986 percent-encode ``value`` (leaving only unreserved ``-._~`` unescaped)."""
    if not isinstance(value, str):
        raise TypeError("URI component must be a string.")
    if contains_lone_surrogate(value):
        raise ValueError("URI component must be valid UTF-8.")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("URI component must be valid UTF-8.") from exc
    return quote(value, safe="-._~")


def encode_path_segment(segment: str) -> str:
    """Validate and RFC 3986-encode a single non-empty API path segment (e.g. an invoice ID)."""
    if not isinstance(segment, str) or not segment.strip():
        raise ValueError("Path segment must be a non-empty string.")
    clean = segment.strip()
    if (
        clean in (".", "..")
        or "/" in clean
        or "\\" in clean
        or "?" in clean
        or "#" in clean
        or contains_control_char(clean)
        or contains_lone_surrogate(clean)
    ):
        raise ValueError("Path segment contains disallowed characters.")
    if contains_anchored_secret_prefix(clean) or _contains_embedded_key_prefix(clean):
        raise ValueError("Path segment must not contain Paymos credentials.")
    return rfc3986_encode(clean)


def validate_invoice_id(invoice_id: str) -> str:
    """Strictly validate a Paymos invoice ID (1..128 ASCII ``[A-Za-z0-9_-]``)."""
    if not isinstance(invoice_id, str) or not _INVOICE_ID_RE.fullmatch(invoice_id):
        raise ValueError(
            "invoice_id must be 1 to 128 ASCII letters, digits, underscores, or hyphens."
        )
    if _contains_embedded_key_prefix(invoice_id) or redact_secrets(invoice_id) != invoice_id:
        raise ValueError("invoice_id must never contain Paymos API or webhook keys.")
    return invoice_id


def validate_prefixed_invoice_id(invoice_id: str) -> str:
    """Strictly validate an ``inv_*`` Paymos invoice identifier."""
    clean = validate_invoice_id(invoice_id)
    if not _PREFIXED_INVOICE_ID_RE.fullmatch(clean):
        raise ValueError("invoice_id must start with 'inv_' followed by 1..124 identifier characters.")
    return clean


def build_hosted_checkout_url(invoice_id: str, *, short: bool = False) -> str:
    """Construct an allowlisted Paymos Hosted Checkout URL from a validated ``invoice_id``."""
    clean_id = validate_invoice_id(invoice_id)
    prefix = PAY_INVOICE_PREFIX if short else CHECKOUT_INVOICE_PREFIX
    return f"{prefix}{clean_id}"


def validate_hosted_checkout_url(url: str) -> str:
    """Strictly allowlist Paymos Hosted Checkout redirect URLs.

    Permits ONLY:
    - ``https://checkout.paymos.io/invoice/{id}``
    - ``https://pay.paymos.io/i/{id}``

    Rejects non-HTTPS schemes, query strings, fragments, ports, userinfo,
    percent-encoding, dot traversal, whitespace/controls, embedded Paymos
    credentials, and all other hosts.
    """
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise ValueError(
            "Checkout payment_url must match https://checkout.paymos.io/invoice/{id} "
            "or https://pay.paymos.io/i/{id}."
        )
    if not url.isascii() or contains_control_char(url):
        raise ValueError("Checkout payment_url must be printable ASCII without controls.")

    match = _CHECKOUT_URL_RE.fullmatch(url)
    if match is None:
        raise ValueError(
            "Checkout payment_url must strictly match https://checkout.paymos.io/invoice/{id} "
            "or https://pay.paymos.io/i/{id} with no query, fragment, port, userinfo, "
            "percent-encoding, or path traversal."
        )

    invoice_id = match.group(1)
    validate_invoice_id(invoice_id)

    parsed = urlsplit(url)
    if (
        parsed.scheme != "https"
        or parsed.netloc not in CHECKOUT_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.port is not None
        or parsed.query != ""
        or parsed.fragment != ""
    ):
        raise ValueError("Checkout payment_url failed structural Hosted Checkout host validation.")

    return url


def is_valid_hosted_checkout_url(url: str) -> bool:
    """Return ``True`` iff ``url`` passes strict Hosted Checkout URL allowlist validation."""
    try:
        validate_hosted_checkout_url(url)
        return True
    except ValueError:
        return False


def validate_api_base_url(
    base_url: str = API_BASE_URL,
    *,
    allow_loopback_http: bool = False,
) -> str:
    """Validate and normalize the Paymos API origin.

    Production traffic is strictly locked to the single canonical origin
    ``https://api.paymos.io`` (both Live and Sandbox use the same origin).
    Loopback ``http://127.0.0.1:<port>``, ``http://localhost:<port>``, and
    ``http://[::1]:<port>`` are permitted ONLY when ``allow_loopback_http=True``
    is explicitly passed for local automated testing.
    """
    if not isinstance(base_url, str) or not base_url or len(base_url) > MAX_URL_LENGTH:
        raise ValueError("base_url must be https://api.paymos.io.")
    if not base_url.isascii() or base_url != base_url.strip() or contains_control_char(base_url):
        raise ValueError("base_url must be printable ASCII without whitespace or controls.")
    if any(ch in base_url for ch in ("?", "#", "\\", "@")):
        raise ValueError("base_url must not contain userinfo, query, fragment, or backslashes.")

    if base_url in (API_BASE_URL, f"{API_BASE_URL}/"):
        return API_BASE_URL

    if allow_loopback_http:
        match = _LOOPBACK_HTTP_RE.fullmatch(base_url)
        if match is not None:
            host = match.group(1)
            port = int(match.group(2))
            if 1 <= port <= 65535:
                return f"http://{host}:{port}"

    raise ValueError(
        "Untrusted API base_url rejected: Paymos Merchant API requests are strictly locked "
        "to https://api.paymos.io (loopback HTTP requires explicit allow_loopback_http=True)."
    )


def validate_api_path(path: str) -> str:
    """Validate a Paymos API request path against traversal and delimiter smuggling."""
    if (
        not isinstance(path, str)
        or not path
        or len(path) > MAX_URL_LENGTH
        or not _PRINTABLE_ASCII_PATH_RE.fullmatch(path)
        or "//" in path
        or any(ch in path for ch in ("?", "#", "\\"))
        or _BAD_PERCENT_ESCAPE_RE.search(path)
        or _ENCODED_FORBIDDEN_PATH_RE.search(path)
    ):
        raise ValueError(
            "Request path must start with '/' and contain printable ASCII without duplicate "
            "slashes, dot traversal, backslashes, '?', '#', whitespace, or encoded controls."
        )

    for segment in path.split("/"):
        if segment in (".", ".."):
            raise ValueError("Request path must not contain dot traversal segments.")
        passes, exceeded = inspect_multi_pass_percent(segment)
        if exceeded:
            raise ValueError("Request path contains excessive nested percent-encoding.")
        for decoded in passes:
            if (
                decoded in (".", "..")
                or "/" in decoded
                or "\\" in decoded
                or "?" in decoded
                or "#" in decoded
                or contains_control_char(decoded)
            ):
                raise ValueError("Request path contains disallowed percent-encoded characters.")

    full_passes, full_exceeded = inspect_multi_pass_percent(path)
    if full_exceeded:
        raise ValueError("Request path contains excessive nested percent-encoding.")
    for decoded_path in full_passes:
        if (
            "//" in decoded_path
            or "\\" in decoded_path
            or "?" in decoded_path
            or "#" in decoded_path
            or contains_control_char(decoded_path)
        ):
            raise ValueError("Request path contains disallowed percent-encoded delimiters.")
        for seg in decoded_path.split("/"):
            if seg in (".", ".."):
                raise ValueError("Request path contains percent-encoded dot traversal.")

    return path
