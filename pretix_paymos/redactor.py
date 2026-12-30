"""Unified multi-pass O(N) fail-closed secret redactor and Paymos credential validator.

Key guarantees:
- Strictly linear-time O(N) character scanners with zero regex backtracking.
- Defeats Pass-0 prefix blinding by building mapped decode views (raw + up to 6
  bounded passes of percent-encoding ``%XX``, JSON ``\\uXXXX`` / surrogate pairs,
  braced ``\\u{...}``, ``\\xXX``, ``\\/``, control escapes, and double-escaped
  backslashes) on the unmodified input, collecting ALL sensitive spans across
  every view, merging spans, and applying ``[REDACTED]`` in a single pass.
- Redacts printable ASCII secrets containing ``#``, ``!``, ``@``, ``$`` and
  other visible symbols, ``HMAC-SHA256`` / ``Bearer`` / ``Basic`` auth tokens
  (including ``+``, ``\\t``, ``%09``, and mixed-case Base64), unbounded ``v1=``
  hex signatures, and registered explicit secrets.
- Fails closed to ``[REDACTED]`` on deeply nested escape evasion (> 6 passes).
- Truncates safely via :func:`redact_and_truncate` without ever splitting a
  ``[REDACTED]`` marker.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from urllib.parse import quote

__all__ = (
    "CREDENTIAL_PREFIXES",
    "MAX_CREDENTIAL_LENGTH",
    "MAX_DECODE_PASSES",
    "MIN_EXPLICIT_SECRET_LENGTH",
    "REDACTED",
    "KeyEnvironment",
    "KeyMetadata",
    "KeyRole",
    "classify_api_key",
    "classify_webhook_secret_environment",
    "contains_anchored_secret_prefix",
    "contains_control_char",
    "contains_lone_surrogate",
    "contains_whitespace_or_control",
    "decode_escaped_variants",
    "mask_key",
    "redact_and_truncate",
    "redact_secrets",
    "sanitize_for_display",
    "scrub_control_chars",
    "validate_api_secret",
    "validate_credential_pair",
    "validate_webhook_secret",
)

REDACTED = "[REDACTED]"
MIN_EXPLICIT_SECRET_LENGTH = 6
MAX_CREDENTIAL_LENGTH = 256
MAX_DECODE_PASSES = 6

CREDENTIAL_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "rs_live_",
    "rs_test_",
    "whsec_",
    "wgt_",
)

_API_KEY_RE = re.compile(r"^(pk|rk)_(live|test)_([!-9;-~]+)\Z", re.ASCII)
_API_SECRET_RE = re.compile(r"^sk_(live|test)_([\x21-\x7e]+)\Z", re.ASCII)
_WEBHOOK_SECRET_RE = re.compile(r"^whsec_[\x21-\x7e]+\Z", re.ASCII)
_ANCHORED_SECRET_PREFIX_RE = re.compile(
    r"(?:^|[^A-Za-z0-9])(?:(?:pk|rk|sk|rs)_(?:live|test)_|(?:whsec|wgt)_)",
    re.IGNORECASE | re.ASCII,
)

# Delimiters that terminate a credential token in structured logs/JSON/HTML/URLs.
# Notably keeps '#', '!', '@', '$', '^', '*', '+', '=', '/', '-', '_', '.', '~', '|'
# and non-escape '%' inside printable ASCII secrets so secrets containing them are never truncated.
_CREDENTIAL_DELIMITERS = frozenset(
    {
        '"',
        "'",
        "`",
        "<",
        ">",
        ",",
        ";",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "\\",
        "&",
    }
)
_AUTH_PROSE_STOPWORDS = frozenset(
    {
        "authentication",
        "authorization",
        "basic",
        "bearer",
        "credentials",
        "credential",
        "token",
        "tokens",
        "header",
        "headers",
        "scheme",
        "signature",
        "signing",
        "secret",
        "verification",
        "digest",
        "validation",
        "setup",
        "mode",
        "access",
        "auth",
        "request",
        "payload",
        "mismatch",
        "missing",
        "invalid",
        "required",
        "failed",
        "error",
        "paymos",
    }
)
_AUTH_TOKEN_DELIMITERS = frozenset(
    {
        '"',
        "'",
        "`",
        "<",
        ">",
        ",",
        ";",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "\\",
        "&",
    }
)
_AUTH_SEPARATORS = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c", "+"})
_V1_WHITESPACE = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c"})
_JSON_CONTROL_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
}
_REDACTED_UPPER = REDACTED.upper()


class KeyRole(str, Enum):
    """Paymos Merchant API key role determined by prefix."""

    PAYMENT = "payment"
    PAYOUT = "payout"


class KeyEnvironment(str, Enum):
    """Paymos environment determined purely by key/secret prefix on ``https://api.paymos.io``."""

    LIVE = "live"
    SANDBOX = "sandbox"


@dataclass(frozen=True)
class KeyMetadata:
    """Validated metadata parsed from a Paymos Merchant API key."""

    role: KeyRole
    environment: KeyEnvironment
    masked_key: str


@dataclass(frozen=True)
class _MappedView:
    text: str
    orig_starts: list[int]
    orig_ends: list[int]


def _is_hex_code(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x46) or (0x61 <= code <= 0x66)


def _hex_value(ch: str) -> int:
    code = ord(ch)
    if 0x30 <= code <= 0x39:
        return code - 0x30
    if 0x41 <= code <= 0x46:
        return code - 0x41 + 10
    if 0x61 <= code <= 0x66:
        return code - 0x61 + 10
    return -1


def _is_ascii_alnum(ch: str) -> bool:
    code = ord(ch)
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ascii_lower(ch: str) -> bool:
    code = ord(ch)
    return 0x61 <= code <= 0x7A


def _is_ascii_upper(ch: str) -> bool:
    code = ord(ch)
    return 0x41 <= code <= 0x5A


def _is_ascii_digit(ch: str) -> bool:
    code = ord(ch)
    return 0x30 <= code <= 0x39


def _is_printable_ascii_only(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            return False
    return True


def _to_ascii_lower(text: str) -> str:
    """Length-preserving ASCII-only lowercasing (safe for Unicode characters like U+0130)."""
    out: list[str] = []
    last = 0
    for idx, ch in enumerate(text):
        code = ord(ch)
        if 0x41 <= code <= 0x5A:
            if idx > last:
                out.append(text[last:idx])
            out.append(chr(code + 0x20))
            last = idx + 1
    if last == 0:
        return text
    if last < len(text):
        out.append(text[last:])
    return "".join(out)


def _starts_with_ascii_ci(text: str, offset: int, target_lower: str) -> bool:
    t_len = len(target_lower)
    if offset < 0 or offset + t_len > len(text):
        return False
    for k in range(t_len):
        c = ord(text[offset + k])
        if 0x41 <= c <= 0x5A:
            c += 0x20
        if c != ord(target_lower[k]):
            return False
    return True


def _is_disallowed_control_code(code: int) -> bool:
    return (
        code <= 0x1F
        or (0x7F <= code <= 0x9F)
        or code == 0x2028
        or code == 0x2029
    )


def contains_lone_surrogate(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any lone UTF-16 surrogate code point."""
    if not isinstance(value, str):
        return False
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def contains_control_char(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains C0/DEL/C1 controls or U+2028/U+2029."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_whitespace_or_control(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any whitespace or disallowed control character."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if ch.isspace() or _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_anchored_secret_prefix(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains an anchored Paymos credential prefix."""
    return isinstance(value, str) and bool(value) and bool(_ANCHORED_SECRET_PREFIX_RE.search(value))


def scrub_control_chars(text: str | None) -> str:
    """Strip ANSI CSI/OSC sequences and replace C0/DEL/C1/line-separator controls in O(N) time."""
    if not isinstance(text, str) or not text:
        return ""
    length = len(text)
    out: list[str] = []
    i = 0
    while i < length:
        ch = text[i]
        code = ord(ch)
        if code == 0x1B and i + 1 < length:
            nxt = text[i + 1]
            if nxt == "[":
                j = i + 2
                while j < length and 0x30 <= ord(text[j]) <= 0x3F:
                    j += 1
                while j < length and 0x20 <= ord(text[j]) <= 0x2F:
                    j += 1
                if j < length and 0x40 <= ord(text[j]) <= 0x7E:
                    i = j + 1
                    continue
            elif nxt == "]":
                j = i + 2
                while j < length:
                    oc = ord(text[j])
                    if oc == 0x07:
                        j += 1
                        break
                    if oc == 0x1B and j + 1 < length and text[j + 1] == "\\":
                        j += 2
                        break
                    j += 1
                i = j
                continue
        if ch in ("\r", "\n", "\t", "\u2028", "\u2029"):
            out.append(" ")
        elif not _is_disallowed_control_code(code):
            out.append(ch)
        i += 1
    return "".join(out)


def mask_key(key: str | None) -> str:
    """Return a log-safe masked representation of a Paymos key (e.g. ``pk_test_****``)."""
    if not isinstance(key, str) or not key.strip():
        return "(not configured)"
    if contains_control_char(key) or contains_lone_surrogate(key):
        return "(invalid)"
    scrubbed = scrub_control_chars(key).strip()
    if not scrubbed:
        return "(not configured)"
    for prefix in CREDENTIAL_PREFIXES:
        if _starts_with_ascii_ci(scrubbed, 0, prefix):
            return scrubbed[: len(prefix)] + "****"
    prefix_len = min(4, len(scrubbed))
    return scrubbed[:prefix_len] + "****"


def classify_api_key(api_key: str) -> KeyMetadata:
    """Validate and classify a Paymos Merchant API key using strict lowercase prefixes.

    Accepts ``pk_live_*``, ``pk_test_*``, ``rk_live_*``, and ``rk_test_*``.
    Explicitly rejects widget keys (``wgt_*``), uppercase prefixes, whitespace,
    colons, and control characters.
    """
    if not isinstance(api_key, str) or not api_key:
        raise ValueError("API key is required.")
    if len(api_key) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API key exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_key)
        or contains_lone_surrogate(api_key)
        or not _is_printable_ascii_only(api_key)
        or ":" in api_key
    ):
        raise ValueError(
            "API key must contain printable ASCII characters without ':', whitespace, or controls."
        )
    if api_key.startswith("wgt_") or _starts_with_ascii_ci(api_key, 0, "wgt_"):
        raise ValueError(
            "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests."
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise ValueError(
            "API key must use a strict lowercase prefix: pk_live_, pk_test_, rk_live_, or rk_test_."
        )
    role_prefix, env_prefix = match.group(1), match.group(2)
    role = KeyRole.PAYMENT if role_prefix == "pk" else KeyRole.PAYOUT
    env = KeyEnvironment.LIVE if env_prefix == "live" else KeyEnvironment.SANDBOX
    return KeyMetadata(role=role, environment=env, masked_key=mask_key(api_key))


def validate_api_secret(api_secret: str) -> KeyEnvironment:
    """Validate a Paymos Merchant API signing secret (``sk_live_*`` or ``sk_test_*``).

    Permits printable non-whitespace ASCII characters including ``#``, ``!``, ``@``, ``$``.
    Never echoes the secret value in error messages.
    """
    if not isinstance(api_secret, str) or not api_secret:
        raise ValueError("API secret is required.")
    if len(api_secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_secret)
        or contains_lone_surrogate(api_secret)
        or not _is_printable_ascii_only(api_secret)
    ):
        raise ValueError(
            "API secret must contain printable non-whitespace ASCII characters without controls."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise ValueError("API secret must use a strict lowercase prefix: sk_live_ or sk_test_.")
    return KeyEnvironment.LIVE if match.group(1) == "live" else KeyEnvironment.SANDBOX


def validate_credential_pair(api_key: str, api_secret: str) -> KeyMetadata:
    """Validate that ``api_key`` and ``api_secret`` are valid and share the same environment."""
    meta = classify_api_key(api_key)
    secret_env = validate_api_secret(api_secret)
    if meta.environment != secret_env:
        raise ValueError(
            "API key and API secret environments must match (live with sk_live_, test with sk_test_)."
        )
    return meta


def classify_webhook_secret_environment(secret: str) -> KeyEnvironment | None:
    """Return explicit environment for ``whsec_live_*``/``whsec_test_*`` secrets, or ``None`` for generic ``whsec_*``."""
    if not isinstance(secret, str):
        return None
    if secret.startswith("whsec_live_"):
        return KeyEnvironment.LIVE
    if secret.startswith("whsec_test_"):
        return KeyEnvironment.SANDBOX
    return None


def validate_webhook_secret(
    secret: str,
    *,
    expected_environment: KeyEnvironment | None = None,
) -> str:
    """Validate a Paymos webhook signing secret (``whsec_<printable-ascii>``) and optional env prefix parity."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("Webhook secret is required.")
    if len(secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("Webhook secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(secret)
        or contains_lone_surrogate(secret)
        or not _WEBHOOK_SECRET_RE.fullmatch(secret)
    ):
        raise ValueError(
            "Webhook secret must match whsec_<printable-ascii> without whitespace or controls."
        )
    if expected_environment is not None:
        secret_env = classify_webhook_secret_environment(secret)
        if secret_env is not None and secret_env != expected_environment:
            raise ValueError(
                "Webhook secret prefix (whsec_live_/whsec_test_) does not match the configured Paymos environment."
            )
    return secret


# ---------------------------------------------------------------------------
# Multi-pass O(N) escape decoder with exact original-offset span mapping
# ---------------------------------------------------------------------------


def _is_valid_percent_at(s: str, i: int) -> bool:
    return (
        i + 2 < len(s)
        and s[i] == "%"
        and _is_hex_code(ord(s[i + 1]))
        and _is_hex_code(ord(s[i + 2]))
    )


def _is_n_hex_at(s: str, start: int, count: int) -> bool:
    if start + count > len(s):
        return False
    for k in range(start, start + count):
        if not _is_hex_code(ord(s[k])):
            return False
    return True


def _parse_braced_unicode(s: str, brace_idx: int) -> tuple[int, int] | None:
    """Parse ``{000...HEX}`` with unbounded leading zeros and <= 6 significant hex digits (<= 0x10FFFF)."""
    length = len(s)
    if brace_idx >= length or s[brace_idx] != "{":
        return None
    p = brace_idx + 1
    saw_zero = False
    while p < length and s[p] == "0":
        saw_zero = True
        p += 1
    sig_start = p
    sig_digits = 0
    while p < length and sig_digits < 6 and _is_hex_code(ord(s[p])):
        p += 1
        sig_digits += 1
    if (not saw_zero and sig_digits == 0) or p >= length or s[p] != "}":
        return None
    cp = 0 if sig_digits == 0 else int(s[sig_start:p], 16)
    if cp > 0x10FFFF:
        return None
    return p, cp


def _has_decodable_escape(s: str) -> bool:
    length = len(s)
    for i, ch in enumerate(s):
        if ch == "%" and _is_valid_percent_at(s, i):
            return True
        if ch == "\\" and i + 1 < length:
            nxt = s[i + 1]
            if nxt in ("/", '"') or nxt in _JSON_CONTROL_ESCAPES:
                return True
            if nxt in ("x", "X") and _is_n_hex_at(s, i + 2, 2):
                return True
            if nxt in ("u", "U") and (
                _is_n_hex_at(s, i + 2, 4) or _parse_braced_unicode(s, i + 2) is not None
            ):
                return True
            if nxt == "\\" and i + 2 < length:
                n2 = s[i + 2]
                if n2 in ("/", '"', "n", "r", "t", "b", "f"):
                    return True
                if n2 in ("x", "X") and _is_n_hex_at(s, i + 3, 2):
                    return True
                if n2 in ("u", "U") and (
                    _is_n_hex_at(s, i + 3, 4) or _parse_braced_unicode(s, i + 3) is not None
                ):
                    return True
    return False


def _decode_one_mapped_pass(view: _MappedView) -> tuple[_MappedView, bool]:
    s = view.text
    in_starts = view.orig_starts
    in_ends = view.orig_ends
    length = len(s)

    out_chars: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    changed = False
    i = 0

    while i < length:
        ch = s[i]

        # 1. Double-escaped JSON / hex / Unicode / slash / quote / control escape (\\u..., \\x..., \\/, \\", \\t)
        if ch == "\\" and i + 2 < length and s[i + 1] == "\\":
            n2 = s[i + 2]
            is_double_target = (
                n2 in ("/", '"', "n", "r", "t", "b", "f")
                or (n2 in ("x", "X") and _is_n_hex_at(s, i + 3, 2))
                or (
                    n2 in ("u", "U")
                    and (_is_n_hex_at(s, i + 3, 4) or _parse_braced_unicode(s, i + 3) is not None)
                )
            )
            if is_double_target:
                out_chars.append("\\")
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 1])
                changed = True
                i += 2
                continue

        # 2. Braced Unicode escape \u{000...H} (unbounded leading zeros, <= 6 significant hex digits, <= 0x10FFFF)
        if ch == "\\" and i + 1 < length and s[i + 1] in ("u", "U"):
            braced = _parse_braced_unicode(s, i + 2)
            if braced is not None:
                close_brace, cp = braced
                emitted = "\ufffd" if (cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF) else chr(cp)
                out_chars.append(emitted)
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[close_brace])
                changed = True
                i = close_brace + 1
                continue

        # 3. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
        if ch == "\\" and i + 1 < length and s[i + 1] in ("u", "U") and _is_n_hex_at(s, i + 2, 4):
            code_unit = int(s[i + 2 : i + 6], 16)
            if (
                0xD800 <= code_unit <= 0xDBFF
                and i + 11 < length
                and s[i + 6] == "\\"
                and s[i + 7] in ("u", "U")
                and _is_n_hex_at(s, i + 8, 4)
            ):
                low_unit = int(s[i + 8 : i + 12], 16)
                if 0xDC00 <= low_unit <= 0xDFFF:
                    combined = 0x10000 + ((code_unit - 0xD800) << 10) + (low_unit - 0xDC00)
                    out_chars.append(chr(combined))
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 11])
                    changed = True
                    i += 12
                    continue
            emitted = "\ufffd" if (0xD800 <= code_unit <= 0xDFFF) else chr(code_unit)
            out_chars.append(emitted)
            out_starts.append(in_starts[i])
            out_ends.append(in_ends[i + 5])
            changed = True
            i += 6
            continue

        # 4. 2-hex escape \xXX
        if ch == "\\" and i + 1 < length and s[i + 1] in ("x", "X") and _is_n_hex_at(s, i + 2, 2):
            cp = int(s[i + 2 : i + 4], 16)
            out_chars.append(chr(cp))
            out_starts.append(in_starts[i])
            out_ends.append(in_ends[i + 3])
            changed = True
            i += 4
            continue

        # 5. JSON escaped slash \/, escaped quote \", and single-char control escapes \n \r \t \b \f
        if ch == "\\" and i + 1 < length:
            nxt = s[i + 1]
            if nxt in ("/", '"'):
                out_chars.append(nxt)
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 1])
                changed = True
                i += 2
                continue
            ctrl_mapped = _JSON_CONTROL_ESCAPES.get(nxt)
            if ctrl_mapped is not None:
                out_chars.append(ctrl_mapped)
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 1])
                changed = True
                i += 2
                continue

        # 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 byte sequence)
        if ch == "%" and _is_valid_percent_at(s, i):
            byte_val = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
            if byte_val < 0x80:
                out_chars.append(chr(byte_val))
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 2])
                changed = True
                i += 3
            else:
                run_start = i
                raw_bytes = bytearray()
                while i < length and _is_valid_percent_at(s, i):
                    b = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
                    if b < 0x80:
                        break
                    raw_bytes.append(b)
                    i += 3
                decoded_run = bytes(raw_bytes).decode("utf-8", errors="replace")
                span_s = in_starts[run_start]
                span_e = in_ends[i - 1]
                for dec_ch in decoded_run:
                    out_chars.append(dec_ch)
                    out_starts.append(span_s)
                    out_ends.append(span_e)
                changed = True
            continue

        out_chars.append(ch)
        out_starts.append(in_starts[i])
        out_ends.append(in_ends[i])
        i += 1

    return _MappedView("".join(out_chars), out_starts, out_ends), changed


def _build_mapped_views(text: str) -> tuple[list[_MappedView], bool]:
    """Build raw + up to MAX_DECODE_PASSES mapped views; flag deeply nested evasion."""
    length = len(text)
    initial = _MappedView(text, list(range(length)), list(range(1, length + 1)))
    views = [initial]
    if "\\" not in text and "%" not in text:
        return views, False

    current = initial
    for _ in range(MAX_DECODE_PASSES):
        if not _has_decodable_escape(current.text):
            return views, False
        nxt, changed = _decode_one_mapped_pass(current)
        if not changed or nxt.text == current.text:
            return views, False
        views.append(nxt)
        current = nxt

    if _has_decodable_escape(current.text):
        probe, probe_changed = _decode_one_mapped_pass(current)
        if probe_changed and probe.text != current.text:
            return views, True

    return views, False


def decode_escaped_variants(text: str) -> tuple[str, ...]:
    """Return bounded multi-pass decoded text variants (raw + percent/JSON/Unicode escapes)."""
    if not isinstance(text, str) or not text:
        return ()
    views, _ = _build_mapped_views(text)
    return tuple(v.text for v in views)


# ---------------------------------------------------------------------------
# Linear-time span scanners (executed uniformly over EVERY mapped view)
# ---------------------------------------------------------------------------


def _expand_explicit_secrets(secrets: Sequence[str]) -> list[str]:
    variants: set[str] = set()

    def _add(candidate: str | None) -> None:
        if not candidate or len(candidate) < MIN_EXPLICIT_SECRET_LENGTH:
            return
        if candidate.upper() in _REDACTED_UPPER:
            return
        variants.add(candidate)

    def _expand_one(base: str) -> None:
        if len(base) < MIN_EXPLICIT_SECRET_LENGTH or base.upper() in _REDACTED_UPPER:
            return
        _add(base)
        try:
            json_utf8 = json.dumps(base, ensure_ascii=False)[1:-1]
            _add(json_utf8)
            if "/" in json_utf8:
                _add(json_utf8.replace("/", "\\/"))
        except (TypeError, ValueError):
            pass
        try:
            json_ascii = json.dumps(base, ensure_ascii=True)[1:-1]
            _add(json_ascii)
        except (TypeError, ValueError):
            pass
        if "/" in base:
            _add(base.replace("/", "\\/"))
        try:
            pct = quote(base, safe="")
            _add(pct)
            _add(pct.lower())
            _add(quote(pct, safe=""))
        except UnicodeEncodeError:
            pass

    for item in secrets:
        if not isinstance(item, str) or not item:
            continue
        _expand_one(item)
        stripped = item.strip()
        if stripped != item:
            _expand_one(stripped)

    return sorted(variants, key=len, reverse=True)


def _is_credential_body_char(ch: str) -> bool:
    code = ord(ch)
    if code <= 0x20 or code >= 0x7F:
        return False
    return ch not in _CREDENTIAL_DELIMITERS


def _is_auth_token_char(ch: str) -> bool:
    code = ord(ch)
    if code <= 0x20 or code >= 0x7F:
        return False
    return ch not in _AUTH_TOKEN_DELIMITERS


def _match_prefix_at(text: str, offset: int) -> str | None:
    for prefix in CREDENTIAL_PREFIXES:
        if _starts_with_ascii_ci(text, offset, prefix):
            return prefix
    return None


def _is_redacted_placeholder_token(token: str) -> bool:
    return token == REDACTED or token == f"{REDACTED}."


def _is_auth_prose_word(token: str) -> bool:
    if not token.isascii() or not token.isalpha():
        return False
    if token.islower() or token.istitle() or token.isupper():
        return token.lower() in _AUTH_PROSE_STOPWORDS
    return False


def _looks_like_bearer_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    if len(token) >= 6:
        return True
    return any(not _is_ascii_lower(ch) for ch in token)


def _looks_like_basic_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    has_upper = False
    has_lower = False
    has_special = False
    for ch in token:
        if _is_ascii_upper(ch):
            has_upper = True
        elif _is_ascii_lower(ch):
            has_lower = True
        elif _is_ascii_digit(ch) or ch in ("+", "/", "=", ":", "-", "_"):
            has_special = True
        else:
            return False
    if len(token) >= 8:
        return True
    return (has_upper and has_lower) or has_special


def _is_basic_token_char(ch: str) -> bool:
    return (
        _is_ascii_upper(ch)
        or _is_ascii_lower(ch)
        or _is_ascii_digit(ch)
        or ch in ("+", "/", "=", ":", "-", "_")
    )


def _match_auth_scheme_at(s: str, offset: int) -> tuple[str, int] | None:
    if _starts_with_ascii_ci(s, offset, "hmac-sha256"):
        return ("hmac", 11)
    if _starts_with_ascii_ci(s, offset, "bearer"):
        return ("bearer", 6)
    if _starts_with_ascii_ci(s, offset, "basic"):
        return ("basic", 5)
    return None


def _is_adjacent_auth_scheme(s: str, pos: int, length: int) -> bool:
    """Return ``True`` if ``s[pos:]`` starts with an auth-scheme keyword followed by a separator or delimiter."""
    matched = _match_auth_scheme_at(s, pos)
    if matched is None:
        return False
    after = pos + matched[1]
    if after >= length:
        return True
    ch = s[after]
    return ch in _AUTH_SEPARATORS or not _is_auth_token_char(ch)


def _collect_auth_scheme_spans(view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
    """Scan ``HMAC-SHA256``, ``Bearer``, and ``Basic`` tokens in strict O(N) worst-case time."""
    s = view.text
    os_ = view.orig_starts
    oe_ = view.orig_ends
    length = len(s)
    i = 0

    # Watermark cache over maximal contiguous token runs to guarantee O(N) even on
    # adversarial inputs such as ("Basic+foo+" * N) + "!".
    cached_run_start = -1
    cached_run_end = -1
    cached_core_end = -1
    # -2 = uncomputed for current run; -1 = all chars in [cached_basic_checked_from, core_end) are valid Basic chars;
    # >= 0 = largest index < core_end holding a non-Basic char.
    cached_basic_last_bad = -2
    cached_basic_checked_from = -1

    while i < length:
        if i > 0 and (_is_ascii_alnum(s[i - 1]) or s[i - 1] == "_"):
            i += 1
            continue

        matched = _match_auth_scheme_at(s, i)
        if matched is None:
            i += 1
            continue
        scheme, scheme_len = matched

        ws_start = i + scheme_len
        ws_end = ws_start
        while ws_end < length and s[ws_end] in _AUTH_SEPARATORS:
            ws_end += 1

        if ws_end == ws_start or ws_end >= length:
            i = max(ws_end, i + 1)
            continue

        tok_start = ws_end

        # R2-H1: Never consume an adjacent auth-scheme keyword (e.g. "Bearer Bearer <jwt>",
        # "Basic Basic <b64>", "HMAC-SHA256 HMAC-SHA256 <key:sig>", "Basic+Basic+<b64>")
        # as the credential token; re-parse from tok_start instead.
        if _is_adjacent_auth_scheme(s, tok_start, length):
            i = tok_start
            continue

        if cached_run_start <= tok_start < cached_run_end:
            tok_end = cached_run_end
            core_end = cached_core_end
        else:
            tok_end = tok_start
            while tok_end < length:
                if s.startswith(REDACTED, tok_end):
                    tok_end += len(REDACTED)
                elif _is_auth_token_char(s[tok_end]):
                    tok_end += 1
                elif s[tok_end] == "\\" and tok_end + 1 < length and s[tok_end + 1] == "/":
                    tok_end += 2
                else:
                    break

            core_end = tok_end
            while core_end > tok_start and s[core_end - 1] == "." and (
                core_end == length or s[core_end].isspace()
            ):
                core_end -= 1

            cached_run_start = tok_start
            cached_run_end = tok_end
            cached_core_end = core_end
            cached_basic_last_bad = -2
            cached_basic_checked_from = core_end

        if core_end > tok_start:
            if scheme == "basic":
                # R2-H2: O(N) memoized check for non-Basic chars inside the cached token run.
                if cached_basic_last_bad == -2:
                    found_bad = -1
                    for idx in range(core_end - 1, tok_start - 1, -1):
                        if not _is_basic_token_char(s[idx]):
                            found_bad = idx
                            break
                    cached_basic_last_bad = found_bad
                    cached_basic_checked_from = tok_start if found_bad == -1 else found_bad
                elif cached_basic_last_bad == -1 and tok_start < cached_basic_checked_from:
                    for idx in range(cached_basic_checked_from - 1, tok_start - 1, -1):
                        if not _is_basic_token_char(s[idx]):
                            cached_basic_last_bad = idx
                            break
                    cached_basic_checked_from = tok_start

                if cached_basic_last_bad >= tok_start:
                    i = max(ws_end, i + 1)
                    continue

                token = s[tok_start:core_end]
                should_redact = _looks_like_basic_token(token)
            elif scheme == "hmac":
                token = s[tok_start:core_end]
                should_redact = (
                    not _is_redacted_placeholder_token(token)
                    and not _is_auth_prose_word(token)
                    and (":" in token or len(token) >= 6)
                )
            else:
                token = s[tok_start:core_end]
                should_redact = _looks_like_bearer_token(token)

            if should_redact:
                out_spans.append((os_[tok_start], oe_[core_end - 1]))
                i = tok_end
                continue

        i = max(ws_end, i + 1)


def _collect_v1_hex_spans(view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
    """Scan unbounded ``v1=<16+ hex>`` signatures in O(N) time with no upper length cap."""
    s = view.text
    os_ = view.orig_starts
    oe_ = view.orig_ends
    length = len(s)
    if length < 19:
        return

    i = 0
    while i <= length - 3:
        c0 = s[i]
        if c0 not in ("v", "V") or s[i + 1] != "1":
            i += 1
            continue
        if i > 0 and (_is_ascii_alnum(s[i - 1]) or s[i - 1] == "_"):
            i += 2
            continue
        p = i + 2
        while p < length and s[p] in _V1_WHITESPACE:
            p += 1
        if p >= length or s[p] != "=":
            i += 2
            continue
        p += 1
        while p < length and s[p] in _V1_WHITESPACE:
            p += 1
        hex_start = p
        while p < length and _is_hex_code(ord(s[p])):
            p += 1
        hex_len = p - hex_start
        right_ok = p == length or not _is_ascii_alnum(s[p])
        if hex_len >= 16 and right_ok:
            out_spans.append((os_[hex_start], oe_[p - 1]))
            i = p
        else:
            i = max(p, i + 2)


def _collect_credential_prefix_spans(view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
    """Scan Paymos credential prefixes including ``#``, ``!``, ``@``, ``$`` in O(N) time."""
    s = view.text
    os_ = view.orig_starts
    oe_ = view.orig_ends
    length = len(s)
    if length < 5:
        return

    i = 0
    while i < length:
        if i > 0 and _is_ascii_alnum(s[i - 1]):
            i += 1
            continue
        matched_prefix = _match_prefix_at(s, i)
        if matched_prefix is None:
            i += 1
            continue

        body_start = i + len(matched_prefix)
        body_end = body_start
        while body_end < length:
            ch = s[body_end]
            if ch == "%":
                if _is_valid_percent_at(s, body_end):
                    break
                body_end += 1
            elif _is_credential_body_char(ch):
                body_end += 1
            elif ch == "\\" and body_end + 1 < length and s[body_end + 1] == "/":
                body_end += 2
            else:
                break

        # Strip a single trailing sentence period only when followed by whitespace or end-of-string.
        # Keep '#', '!', '@', '$' intact so printable ASCII secrets ending in them are never leaked.
        core_end = body_end
        if (
            core_end > body_start
            and s[core_end - 1] == "."
            and (core_end == length or s[core_end].isspace())
        ):
            core_end -= 1

        # Preserve pure-asterisk masked placeholders (e.g. "pk_test_****" or "pk_live_*").
        stars_start = core_end
        while stars_start > body_start and s[stars_start - 1] == "*":
            stars_start -= 1
        if stars_start == body_start:
            i = max(body_end, body_start)
            continue

        out_spans.append((os_[i], oe_[core_end - 1]))
        i = body_end


def _collect_explicit_secret_spans(
    view: _MappedView,
    expanded_secrets: list[str],
    out_spans: list[tuple[int, int]],
) -> None:
    if not expanded_secrets:
        return
    s = view.text
    os_ = view.orig_starts
    oe_ = view.orig_ends
    s_len = len(s)
    for variant in expanded_secrets:
        v_len = len(variant)
        if v_len == 0 or v_len > s_len:
            continue
        pos = 0
        while pos <= s_len - v_len:
            idx = s.find(variant, pos)
            if idx == -1:
                break
            out_spans.append((os_[idx], oe_[idx + v_len - 1]))
            pos = idx + v_len


def _merge_spans(spans: list[tuple[int, int]], text_len: int) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if 0 <= s < e <= text_len]
    if len(valid) <= 1:
        return valid
    valid.sort(key=lambda item: (item[0], item[1]))
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def _apply_spans(text: str, spans: list[tuple[int, int]]) -> str:
    merged = _merge_spans(spans, len(text))
    if not merged:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def _collect_all_spans_across_views(
    views: list[_MappedView],
    expanded_secrets: list[str],
) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for view in views:
        _collect_explicit_secret_spans(view, expanded_secrets, spans)
        _collect_auth_scheme_spans(view, spans)
        _collect_v1_hex_spans(view, spans)
        _collect_credential_prefix_spans(view, spans)
    return spans


def redact_secrets(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact Paymos credentials, auth tokens, webhook signatures, and explicit secrets in O(N) time.

    Collects ALL sensitive spans across raw text AND multi-pass decoded views
    BEFORE mutating the string so Pass-0 replacements can never blind later
    escape passes. Fails closed to ``[REDACTED]`` if deeply nested escape
    evasion (> 6 passes) or residual sensitive material remains.
    """
    if not isinstance(text, str) or not text:
        return ""

    expanded = _expand_explicit_secrets(secrets)
    views, exceeded_depth = _build_mapped_views(text)
    if exceeded_depth:
        return REDACTED

    spans = _collect_all_spans_across_views(views, expanded)
    result = _apply_spans(text, spans) if spans else text

    # Fail-closed post-check against second-order splice evasion.
    check_views, check_exceeded = _build_mapped_views(result)
    if check_exceeded:
        return REDACTED
    residual = _collect_all_spans_across_views(check_views, expanded)
    if residual:
        return REDACTED
    return result


def sanitize_for_display(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact secrets and strip ANSI/control characters for safe single-line logging or display."""
    return scrub_control_chars(redact_secrets(text, secrets)).strip()


def redact_and_truncate(
    text: str | None,
    max_len: int,
    secrets: Sequence[str] = (),
    *,
    ellipsis: str = "...",
) -> str:
    """Redact secrets, scrub controls, and truncate to ``<= max_len`` without splitting ``[REDACTED]``."""
    if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
        raise ValueError("max_len must be a non-negative integer.")
    if not isinstance(ellipsis, str):
        raise TypeError("ellipsis must be a string.")
    if max_len == 0 or not isinstance(text, str) or not text:
        return ""

    sanitized = sanitize_for_display(text, secrets)
    if len(sanitized) <= max_len:
        return sanitized

    eff_ellipsis = ellipsis if len(ellipsis) <= max_len else ""
    cut = max_len - len(eff_ellipsis)

    # Never cut through any [REDACTED] placeholder.
    marker_len = len(REDACTED)
    search_pos = 0
    while True:
        found = sanitized.find(REDACTED, search_pos)
        if found == -1 or found >= cut:
            break
        if found < cut < found + marker_len:
            cut = found
            break
        search_pos = found + marker_len

    if eff_ellipsis:
        while cut > 0 and sanitized[cut - 1] == " ":
            cut -= 1

    return sanitized[:cut] + eff_ellipsis
