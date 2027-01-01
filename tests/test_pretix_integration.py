"""End-to-end pretix plugin, payment provider, security binding, and webhook lifecycle tests."""

from __future__ import annotations

import http.server
import importlib.metadata
import io
import json
import re
import socketserver
import subprocess
import sys
import threading
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

import pretix_paymos
from pretix_paymos.apps import PluginApp, PretixPluginMeta
from pretix_paymos.payment import (
    SECRET_REDACTED,
    OrderPaymentStates,
    OrderRefundStates,
    PaymentException,
    PaymosPaymentProvider,
    ValidationError,
    _build_external_order_id,
    _truncate_utf16,
)
from pretix_paymos.signals import register_payment_provider
from pretix_paymos.signing import utf16_len
from pretix_paymos.urls import event_patterns, urlpatterns
from pretix_paymos.views import PaymosWebhookView, paymos_webhook_view
from pretix_paymos.webhooks import EventDeduplicator, build_webhook_signature_header


@dataclass
class _MockOrganizer:
    slug: str = "acme"


@dataclass
class _MockItem:
    name: str


@dataclass
class _MockPosition:
    item: _MockItem
    price: Decimal


@dataclass
class _MockOrder:
    code: str
    email: str = "attendee@example.com"
    positions: list[_MockPosition] = field(default_factory=list)
    event: Any = None
    testmode: bool | None = None
    pending_sum: Decimal | None = None
    logged_actions: list[tuple[str, Any]] = field(default_factory=list)

    def log_action(self, action: str, data: Any = None) -> None:
        self.logged_actions.append((action, data))


class QuotaExceededException(Exception):
    """Simulated pretix Quota.QuotaExceededException."""


@dataclass
class _MockOrderPayment:
    order: _MockOrder
    amount: Decimal
    local_id: int = 1
    state: str = OrderPaymentStates.PAYMENT_STATE_CREATED
    info_data: dict[str, Any] = field(default_factory=dict)
    confirm_calls: int = 0
    fail_calls: int = 0
    save_calls: int = 0
    raise_quota_on_confirm: bool = False

    @property
    def full_id(self) -> str:
        return f"{self.order.code}-P-{self.local_id}"

    def save(self, update_fields: list[str] | None = None) -> None:
        del update_fields
        self.save_calls += 1

    def confirm(self) -> None:
        if self.raise_quota_on_confirm:
            raise QuotaExceededException("No tickets left")
        self.confirm_calls += 1
        self.state = OrderPaymentStates.PAYMENT_STATE_CONFIRMED

    def fail(self, log_data: dict[str, Any] | None = None) -> None:
        del log_data
        self.fail_calls += 1
        self.state = OrderPaymentStates.PAYMENT_STATE_FAILED


@dataclass
class _MockOrderRefund:
    order: _MockOrder
    payment: _MockOrderPayment
    amount: Decimal
    local_id: int = 1
    state: str = OrderRefundStates.REFUND_STATE_CREATED
    info_data: dict[str, Any] = field(default_factory=dict)
    done_calls: int = 0
    save_calls: int = 0

    @property
    def full_id(self) -> str:
        return f"{self.order.code}-R-{self.local_id}"

    def save(self, update_fields: list[str] | None = None) -> None:
        del update_fields
        self.save_calls += 1

    def done(self) -> None:
        self.done_calls += 1
        self.state = OrderRefundStates.REFUND_STATE_DONE


@dataclass
class _MockEvent:
    slug: str
    currency: str
    settings: dict[str, Any]
    pk: int = 1
    testmode: bool = False
    organizer: _MockOrganizer = field(default_factory=_MockOrganizer)
    paymos_payments: list[_MockOrderPayment] = field(default_factory=list)
    paymos_refunds: list[_MockOrderRefund] = field(default_factory=list)


@dataclass
class _MockHttpRequest:
    method: str
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)
    event: Any = None
    META: dict[str, str] = field(default_factory=dict)


class _ChunkedMockRequest:
    """Simulates a chunked HTTP request where request.body must NEVER be read unbounded."""

    def __init__(self, method: str, stream_bytes: bytes, event: Any, headers: dict[str, str] | None = None) -> None:
        self.method = method
        self.event = event
        self.headers = headers or {}
        self.META: dict[str, str] = {}
        self._stream = io.BytesIO(stream_bytes)
        self._read_started = False
        self.read_calls: list[int] = []
        self.body_accessed = False

    def read(self, size: int = -1) -> bytes:
        self._read_started = True
        self.read_calls.append(size)
        return self._stream.read(size)

    @property
    def body(self) -> bytes:
        self.body_accessed = True
        raise AssertionError("Unbounded request.body must not be touched for unread streaming requests")


class _MockPaymosServer:
    def __init__(self, handler_cls: type[http.server.BaseHTTPRequestHandler]) -> None:
        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler_cls)
        self._server.daemon_threads = True
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _MockPaymosServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def _synth_live_key(suffix: str) -> str:
    return "pk_" + "live_" + suffix


def _synth_live_secret(suffix: str) -> str:
    return "sk_" + "live_" + suffix


def test_c1_boot_import_never_triggers_app_registry_not_ready() -> None:
    """Simulate real pretix Django boot where importing pretix.base.models raises AppRegistryNotReady."""
    pkg_root = str(Path(__file__).parent.parent)
    probe = r"""
import importlib.abc, sys

class AppRegistryNotReady(RuntimeError):
    pass

class _BlockModelsFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname in ("pretix.base.models", "pretix.base.payment"):
            raise AppRegistryNotReady("Apps aren't loaded yet.")
        return None

sys.meta_path.insert(0, _BlockModelsFinder())
import pretix_paymos
assert not hasattr(pretix_paymos, "default_app_config")
assert pretix_paymos.PretixPluginMeta.name == "Paymos Crypto Payments"
assert pretix_paymos.PluginApp.default is True
assert "pretix_paymos.payment" not in sys.modules
assert "pretix_paymos.views" not in sys.modules
# Lazy PEP 562 access works once needed:
assert pretix_paymos.PaymosPaymentProvider.identifier == "paymos"
"""
    res = subprocess.run(
        [sys.executable, "-c", probe],
        cwd=pkg_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"Boot import probe failed:\nSTDOUT: {res.stdout}\nSTDERR: {res.stderr}"


def test_c2_plugin_metadata_signals_urls_and_entry_point() -> None:
    assert PluginApp.name == "pretix_paymos"
    assert PluginApp.default is True
    assert PluginApp.PretixPluginMeta is PretixPluginMeta
    assert pretix_paymos.PretixPluginMeta is PretixPluginMeta
    assert PretixPluginMeta.name == "Paymos Crypto Payments"
    assert PretixPluginMeta.author == "Paymos Labs"
    assert PretixPluginMeta.visible is True
    assert PretixPluginMeta.version == pretix_paymos.__version__
    assert re.fullmatch(r"\d+\.\d+\.\d+", PretixPluginMeta.version)
    assert PretixPluginMeta.category == "PAYMENT"
    assert PretixPluginMeta.compatibility == "pretix>=2024.1.0"

    app = PluginApp()
    app.ready()
    assert register_payment_provider(sender=None) is PaymosPaymentProvider

    # C2: event_patterns holds webhook route; urlpatterns MUST remain empty (never duplicated).
    assert len(event_patterns) == 1
    assert urlpatterns == []
    assert getattr(PaymosWebhookView, "csrf_exempt", False) is True
    assert getattr(paymos_webhook_view, "csrf_exempt", False) is True

    # R2-M2: verify payment.py imports safelink from real pretix.base.views.redirect.
    payment_src = (Path(__file__).parent.parent / "pretix_paymos" / "payment.py").read_text(encoding="utf-8")
    assert "from pretix.base.views.redirect import safelink" in payment_src

    pyproject = tomllib.loads((Path(__file__).parent.parent / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == PretixPluginMeta.version
    assert pyproject["project"]["entry-points"]["pretix.plugin"] == {
        "pretix_paymos": "pretix_paymos:PretixPluginMeta"
    }

    eps = importlib.metadata.entry_points(group="pretix.plugin")
    matching = [ep for ep in eps if ep.name == "pretix_paymos"]
    if matching:
        assert matching[0].load() is PretixPluginMeta


def test_h1_h7_m3_l2_settings_clean_testmode_guard_and_helpers() -> None:
    live_key = _synth_live_key("demo")
    live_secret = _synth_live_secret("demo")

    sandbox_event = _MockEvent(
        slug="conf2026",
        currency="USD",
        testmode=True,
        settings={
            "payment_paymos_project_id": "prj_1",
            "payment_paymos_api_key": "pk_test_demo",
            "payment_paymos_api_secret": "sk_test_demo",
            "payment_paymos_webhook_secret": "whsec_demo_1",
        },
    )
    provider = PaymosPaymentProvider(sandbox_event)
    assert list(provider.settings_form_fields.keys()) == [
        "project_id",
        "api_key",
        "api_secret",
        "webhook_secret",
        "previous_webhook_secret",
        "webhook_tolerance_seconds",
        "preferred_network",
        "customer_fee_percent",
    ]
    assert provider.test_mode_message is not None
    assert "Sandbox" in str(provider.test_mode_message)
    assert provider.is_allowed(None, total=Decimal("10.00")) is True
    assert provider.is_allowed(None, total=Decimal("0.00")) is False
    assert provider.order_change_allowed(_MockOrder(code="T1", testmode=True, pending_sum=Decimal("10.00"))) is True

    # H1: settings_form_clean preserves unchanged SECRET_REDACTED secrets and validates new values.
    cleaned = provider.settings_form_clean(
        {
            "payment_paymos_project_id": "prj_1",
            "payment_paymos_api_key": "pk_test_demo",
            "payment_paymos_api_secret": SECRET_REDACTED,
            "payment_paymos_webhook_secret": SECRET_REDACTED,
            "payment_paymos_previous_webhook_secret": "",
            "payment_paymos_webhook_tolerance_seconds": 600,
            "payment_paymos_customer_fee_percent": 50,
        }
    )
    assert cleaned["payment_paymos_webhook_tolerance_seconds"] == 600

    # H1: settings_form_clean rejects env mismatch, payout keys, widget keys, bad whsec, bad tolerance.
    with pytest.raises(ValidationError):
        provider.settings_form_clean(
            {
                "payment_paymos_project_id": "prj_1",
                "payment_paymos_api_key": live_key,
                "payment_paymos_api_secret": "sk_test_demo",
                "payment_paymos_webhook_secret": "whsec_demo_1",
            }
        )
    with pytest.raises(ValidationError):
        provider.settings_form_clean(
            {
                "payment_paymos_project_id": "prj_1",
                "payment_paymos_api_key": "rk_test_payout",
                "payment_paymos_api_secret": "sk_test_demo",
                "payment_paymos_webhook_secret": "whsec_demo_1",
            }
        )
    with pytest.raises(ValidationError):
        provider.settings_form_clean(
            {
                "payment_paymos_project_id": "prj_1",
                "payment_paymos_api_key": "pk_test_demo",
                "payment_paymos_api_secret": "sk_test_demo",
                "payment_paymos_webhook_secret": "bad_secret",
            }
        )
    with pytest.raises(ValidationError):
        provider.settings_form_clean(
            {
                "payment_paymos_project_id": "prj_1",
                "payment_paymos_api_key": "pk_test_demo",
                "payment_paymos_api_secret": "sk_test_demo",
                "payment_paymos_webhook_secret": "whsec_demo_1",
                "payment_paymos_webhook_tolerance_seconds": 999999,
            }
        )

    # H7: Live key is STRICTLY disallowed in testmode events AND testmode orders (incl. execute_payment).
    live_in_test_event = _MockEvent(
        slug="testlive",
        currency="USD",
        testmode=True,
        settings={
            "payment_paymos_project_id": "prj_live",
            "payment_paymos_api_key": live_key,
            "payment_paymos_api_secret": live_secret,
            "payment_paymos_webhook_secret": "whsec_live_1",
        },
    )
    live_provider = PaymosPaymentProvider(live_in_test_event)
    assert live_provider.test_mode_message is None
    assert live_provider.is_allowed(None, total=Decimal("25.00")) is False
    assert live_provider.order_change_allowed(_MockOrder(code="L1", testmode=True)) is False
    with pytest.raises(PaymentException, match="Live Paymos API keys"):
        live_provider.execute_payment(
            None,
            _MockOrderPayment(order=_MockOrder(code="L1", testmode=True), amount=Decimal("25.00")),
        )

    # Unsupported event currency -> is_allowed False.
    bad_curr_event = _MockEvent(slug="btc", currency="BTC", settings=dict(sandbox_event.settings))
    assert PaymosPaymentProvider(bad_curr_event).is_allowed(None, total=Decimal("10.00")) is False

    # C5 & M3: wgt_* slug prefixed safely + UTF-16 truncation handles astral characters.
    wgt_event = _MockEvent(slug="wgt_event", currency="USD", settings={})
    wgt_payment = _MockOrderPayment(order=_MockOrder(code="ORD1"), amount=Decimal("10.00"))
    ext_id = _build_external_order_id(wgt_event, wgt_payment)
    assert ext_id.startswith("pretix-wgt_event-")
    assert utf16_len(ext_id) <= 128

    astral = "\U0001f3ab" * 80  # 160 UTF-16 code units
    truncated = _truncate_utf16(astral, 128)
    assert utf16_len(truncated) == 128
    assert len(truncated) == 64

    # L2: settings_content_render, matching_id, refund_matching_id, refund_control_render.
    assert "/acme/conf2026/paymos/webhook/" in str(provider.settings_content_render(None))
    sample_pay = _MockOrderPayment(
        order=_MockOrder(code="M1"),
        amount=Decimal("10.00"),
        info_data={"invoice_id": "inv_match_1"},
    )
    sample_ref = _MockOrderRefund(
        order=_MockOrder(code="M1"),
        payment=sample_pay,
        amount=Decimal("10.00"),
        info_data={"withdrawal_id": "wdr_match_1", "invoice_id": "inv_match_1", "status": "created"},
    )
    assert provider.matching_id(sample_pay) == "inv_match_1"
    assert provider.refund_matching_id(sample_ref) == "wdr_match_1"
    assert "wdr_match_1" in str(provider.refund_control_render(None, sample_ref))


def test_h8_payment_cancel_and_refund_state_transitions() -> None:
    api_calls: list[dict[str, Any]] = []

    class PaymosMockHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8")) if raw else {}
            api_calls.append({"path": self.path, "body": body})

            if self.path == "/v1/invoices":
                self._write_json(
                    201,
                    {
                        "invoice_id": "inv_pretix_001",
                        "project_id": body["project_id"],
                        "status": "awaiting_client",
                        "is_test": True,
                        "payment_url": "https://checkout.paymos.io/invoice/inv_pretix_001",
                    },
                )
            elif self.path == "/v1/invoices/inv_pretix_001/cancel":
                self._write_json(200, {"invoice_id": "inv_pretix_001", "status": "cancelled"})
            elif self.path == "/v1/refunds":
                status = "failed" if body.get("external_order_id", "").endswith("-R-3") else "created"
                self._write_json(
                    201,
                    {
                        "withdrawal_id": "wdr_pretix_ref_1",
                        "invoice_id": body["invoice_id"],
                        "mode": body["mode"],
                        "amount": "99.00",
                        "currency": "USDT",
                        "network": "TON",
                        "status": status,
                        "is_test": True,
                    },
                )
            else:
                self._write_json(404, {"title": "Not Found", "status": 404, "detail": "Not found", "code": "not_found"})

        def _write_json(self, status: int, data: dict[str, Any]) -> None:
            payload = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with _MockPaymosServer(PaymosMockHandler) as srv:
        event = _MockEvent(
            slug="pycon2026",
            currency="USD",
            testmode=True,
            settings={
                "payment_paymos_project_id": "prj_pretix_1",
                "payment_paymos_api_key": "pk_test_pretix",
                "payment_paymos_api_secret": "sk_test_pretix",
                "payment_paymos_webhook_secret": "whsec_primary_secret",
                "payment_paymos_preferred_network": "TON",
                "payment_paymos_customer_fee_percent": 25,
            },
        )
        provider = PaymosPaymentProvider(event, api_base_url=srv.base_url, allow_loopback_http=True)
        order = _MockOrder(
            code="AB12C",
            email="buyer@example.com",
            event=event,
            testmode=True,
            positions=[_MockPosition(item=_MockItem("Standard Ticket"), price=Decimal("99.00"))],
        )
        payment = _MockOrderPayment(order=order, amount=Decimal("99.00"), local_id=1)

        # H8: execute_payment sets PAYMENT_STATE_PENDING.
        redirect_url = provider.execute_payment(None, payment)
        assert redirect_url == "https://checkout.paymos.io/invoice/inv_pretix_001"
        assert payment.state == OrderPaymentStates.PAYMENT_STATE_PENDING
        assert "network" not in api_calls[0]["body"]

        # Cancel pending payment -> CANCELED; second cancel is idempotent (no extra API call).
        provider.cancel_payment(payment, reason="Customer canceled checkout")
        assert payment.state == OrderPaymentStates.PAYMENT_STATE_CANCELED
        calls_before = len(api_calls)
        provider.cancel_payment(payment)
        assert len(api_calls) == calls_before

        # H8: Confirmed/refunded payment cannot be canceled!
        payment.state = OrderPaymentStates.PAYMENT_STATE_CONFIRMED
        with pytest.raises(PaymentException, match="already confirmed"):
            provider.cancel_payment(payment)

        # H8: execute_refund sets REFUND_STATE_TRANSIT on created and REFUND_STATE_FAILED on immediate failure.
        full_refund = _MockOrderRefund(order=order, payment=payment, amount=Decimal("99.00"), local_id=2)
        provider.execute_refund(full_refund)
        assert full_refund.state == OrderRefundStates.REFUND_STATE_TRANSIT
        assert full_refund.info_data["withdrawal_id"] == "wdr_pretix_ref_1"

        failed_refund = _MockOrderRefund(order=order, payment=payment, amount=Decimal("99.00"), local_id=3)
        provider.execute_refund(failed_refund)
        assert failed_refund.state == OrderRefundStates.REFUND_STATE_FAILED


def test_c3_c4_h2_h8_h9_m2_l3_webhook_hardening_and_canonical_lifecycle() -> None:
    primary_secret = "whsec_primary_pretix"
    previous_secret = "whsec_previous_pretix"
    live_key = _synth_live_key("live1")
    now = 1700000000

    event = _MockEvent(
        slug="ev1",
        pk=10,
        currency="USD",
        settings={
            "payment_paymos_project_id": "prj_ev1",
            "payment_paymos_api_key": live_key,
            "payment_paymos_webhook_secret": primary_secret,
            "payment_paymos_previous_webhook_secret": "   ",  # M2: whitespace-only -> None
            "payment_paymos_webhook_tolerance_seconds": "   ",  # M2: whitespace-only -> default 300
        },
    )
    order1 = _MockOrder(code="ORD1", event=event, testmode=False)
    pay_live = _MockOrderPayment(
        order=order1,
        amount=Decimal("25.00"),
        state=OrderPaymentStates.PAYMENT_STATE_PENDING,
        info_data={
            "invoice_id": "inv_live_1",
            "external_order_id": "ev1-ORD1-P-1",
            "currency": "USD",
            "is_test": False,
        },
    )
    pay_over = _MockOrderPayment(
        order=_MockOrder(code="ORD2", event=event, testmode=False),
        amount=Decimal("30.00"),
        state=OrderPaymentStates.PAYMENT_STATE_PENDING,
        info_data={"invoice_id": "inv_over_1", "currency": "USD", "is_test": False},
    )
    pay_under = _MockOrderPayment(
        order=_MockOrder(code="ORD3", event=event, testmode=False),
        amount=Decimal("40.00"),
        state=OrderPaymentStates.PAYMENT_STATE_PENDING,
        info_data={"invoice_id": "inv_under_1", "currency": "USD", "is_test": False},
    )
    pay_exp = _MockOrderPayment(
        order=_MockOrder(code="ORD4", event=event, testmode=False),
        amount=Decimal("45.00"),
        state=OrderPaymentStates.PAYMENT_STATE_PENDING,
        info_data={"invoice_id": "inv_exp_1", "currency": "USD", "is_test": False},
    )
    pay_canc = _MockOrderPayment(
        order=_MockOrder(code="ORD5", event=event, testmode=False),
        amount=Decimal("50.00"),
        state=OrderPaymentStates.PAYMENT_STATE_PENDING,
        info_data={"invoice_id": "inv_canc_1", "currency": "USD", "is_test": False},
    )
    pay_quota = _MockOrderPayment(
        order=_MockOrder(code="ORD6", event=event, testmode=False),
        amount=Decimal("60.00"),
        state=OrderPaymentStates.PAYMENT_STATE_PENDING,
        info_data={"invoice_id": "inv_quota_1", "currency": "USD", "is_test": False},
        raise_quota_on_confirm=True,
    )
    refund_wdr = _MockOrderRefund(
        order=order1,
        payment=pay_live,
        amount=Decimal("25.00"),
        state=OrderRefundStates.REFUND_STATE_TRANSIT,
        info_data={"withdrawal_id": "wdr_ref_1", "invoice_id": "inv_live_1", "is_test": False},
    )
    refund_rewound = _MockOrderRefund(
        order=_MockOrder(code="ORD2", event=event, testmode=False),
        payment=pay_over,
        amount=Decimal("30.00"),
        state=OrderRefundStates.REFUND_STATE_TRANSIT,
        info_data={"withdrawal_id": "wdr_ref_2", "invoice_id": "inv_over_1", "is_test": False},
    )
    event.paymos_payments = [pay_live, pay_over, pay_under, pay_exp, pay_canc, pay_quota]
    event.paymos_refunds = [refund_wdr, refund_rewound]

    dedup = EventDeduplicator()
    view = PaymosWebhookView.as_view(now_seconds=now, deduplicator=dedup)

    def _deliver(
        event_id: str,
        event_type: str,
        data: dict[str, Any],
        *,
        secret: str = primary_secret,
        target_event: Any = event,
        view_fn: Any = view,
    ) -> Any:
        raw = json.dumps(
            {
                "event_id": event_id,
                "event_type": event_type,
                "version": 1,
                "occurred_at": now,
                "data": data,
            }
        ).encode("utf-8")
        sig = build_webhook_signature_header(secret, now, raw)
        return view_fn(
            _MockHttpRequest(
                method="POST",
                body=raw,
                headers={"X-Webhook-Signature": sig},
                event=target_event,
            )
        )

    # C4: Malformed Content-Length -> 400 invalid_content_length.
    for bad_cl in ("abc", "-5", "10, 10"):
        resp_bad_cl = view(
            _MockHttpRequest(method="POST", body=b"{}", headers={"Content-Length": bad_cl}, event=event)
        )
        assert resp_bad_cl.status_code == 400
        assert resp_bad_cl.json()["code"] == "invalid_content_length"

    # C4: Chunked unread stream > 1 MiB reads at most max_bytes+1 without touching request.body!
    chunked_req = _ChunkedMockRequest("POST", b"x" * (1024 * 1024 + 500), event=event)
    resp_chunked_413 = view(chunked_req)
    assert resp_chunked_413.status_code == 413
    assert resp_chunked_413.json()["code"] == "payload_too_large"
    assert chunked_req.read_calls == [1024 * 1024 + 1]
    assert chunked_req.body_accessed is False

    # M2: Non-ASCII / malformed tolerance string returns uniform 401.
    bad_tol_event = _MockEvent(
        slug="badtol",
        currency="USD",
        settings={
            "payment_paymos_webhook_secret": primary_secret,
            "payment_paymos_webhook_tolerance_seconds": "\u0661\u0662",  # non-ASCII digits
        },
    )
    resp_bad_tol = _deliver("evt_tol", "invoice.paid", {"invoice_id": "inv_live_1"}, target_event=bad_tol_event)
    assert resp_bad_tol.status_code == 401
    assert resp_bad_tol.json()["code"] == "invalid_signature"

    # C3: Sandbox-pays-Live attack MUST be blocked without confirming!
    resp_sb = _deliver(
        "evt_sb_attack",
        "invoice.paid",
        {
            "invoice_id": "inv_live_1",
            "project_id": "prj_ev1",
            "status": "paid",
            "is_test": True,
            "order": {"external_id": "ev1-ORD1-P-1", "amount": "25.00", "currency": "USD"},
        },
    )
    assert resp_sb.json()["action"] == "binding_mismatch"
    assert pay_live.state == OrderPaymentStates.PAYMENT_STATE_PENDING
    assert pay_live.confirm_calls == 0

    # C3: Cross-project project_id mismatch blocked!
    resp_prj = _deliver(
        "evt_prj_attack",
        "invoice.paid",
        {"invoice_id": "inv_live_1", "project_id": "prj_other", "status": "paid", "is_test": False},
    )
    assert resp_prj.json()["action"] == "binding_mismatch"
    assert pay_live.confirm_calls == 0

    # C3: Amount mismatch blocked!
    resp_amt = _deliver(
        "evt_amt_attack",
        "invoice.paid",
        {
            "invoice_id": "inv_live_1",
            "project_id": "prj_ev1",
            "status": "paid",
            "is_test": False,
            "order": {"external_id": "ev1-ORD1-P-1", "amount": "0.01", "currency": "USD"},
        },
    )
    assert resp_amt.json()["action"] == "binding_mismatch"
    assert pay_live.confirm_calls == 0

    # C3: Currency mismatch blocked!
    resp_curr = _deliver(
        "evt_curr_attack",
        "invoice.paid",
        {
            "invoice_id": "inv_live_1",
            "project_id": "prj_ev1",
            "status": "paid",
            "is_test": False,
            "order": {"external_id": "ev1-ORD1-P-1", "amount": "25.00", "currency": "EUR"},
        },
    )
    assert resp_curr.json()["action"] == "binding_mismatch"
    assert pay_live.confirm_calls == 0

    # C3 & B9-12: Conflicting external_order_id for stored invoice_id is never matched/confirmed
    # (returns retryable 503 payment_not_found or binding_mismatch).
    resp_conf = _deliver(
        "evt_ext_conflict",
        "invoice.paid",
        {
            "invoice_id": "inv_live_1",
            "project_id": "prj_ev1",
            "status": "paid",
            "is_test": False,
            "order": {"external_id": "OTHER-ORDER", "amount": "25.00", "currency": "USD"},
        },
    )
    assert (resp_conf.status_code == 503 and resp_conf.json()["code"] == "payment_not_found") or (
        resp_conf.json().get("action") == "binding_mismatch"
    )
    assert pay_live.confirm_calls == 0

    # C3: Status inconsistent with event_type blocked!
    resp_stat = _deliver(
        "evt_stat_conflict",
        "invoice.paid",
        {"invoice_id": "inv_live_1", "status": "expired", "is_test": False},
    )
    assert resp_stat.json()["action"] == "binding_mismatch"
    assert pay_live.confirm_calls == 0

    # Valid Live invoice.paid confirms cleanly!
    resp_ok = _deliver(
        "evt_live_paid_1",
        "invoice.paid",
        {
            "invoice_id": "inv_live_1",
            "project_id": "prj_ev1",
            "status": "paid",
            "is_test": False,
            "order": {"external_id": "ev1-ORD1-P-1", "amount": "25.00", "currency": "USD"},
        },
    )
    assert resp_ok.status_code == 200
    assert resp_ok.json() == {"received": True, "duplicate": False, "action": "payment_confirmed"}
    assert pay_live.state == OrderPaymentStates.PAYMENT_STATE_CONFIRMED
    assert "evt_live_paid_1" in pay_live.info_data["processed_event_ids"]

    # H9: Multi-worker DB-level idempotency via processed_event_ids even on a brand-new EventDeduplicator!
    fresh_worker_view = PaymosWebhookView.as_view(now_seconds=now, deduplicator=EventDeduplicator())
    resp_multi_worker = _deliver(
        "evt_live_paid_1",
        "invoice.paid",
        {"invoice_id": "inv_live_1", "project_id": "prj_ev1", "status": "paid", "is_test": False},
        view_fn=fresh_worker_view,
    )
    assert resp_multi_worker.json() == {"received": True, "duplicate": True, "action": "duplicate_event"}
    assert pay_live.confirm_calls == 1

    # H8: Late expired/cancelled/underpaid on CONFIRMED payment NEVER overwrites info["status"]!
    for late_evt, late_status in (
        ("invoice.expired", "expired"),
        ("invoice.cancelled", "cancelled"),
        ("invoice.underpaid", "underpaid"),
    ):
        resp_late = _deliver(
            f"evt_late_{late_status}",
            late_evt,
            {"invoice_id": "inv_live_1", "status": late_status, "is_test": False},
        )
        assert resp_late.json()["action"] == "ignored_terminal_payment"
        assert pay_live.state == OrderPaymentStates.PAYMENT_STATE_CONFIRMED
        assert pay_live.info_data["status"] == "paid"

    # H2: Canonical invoice.paid_over, invoice.underpaid, invoice.expired, invoice.cancelled, invoice.paid_late.
    assert _deliver("evt_over_1", "invoice.paid_over", {"invoice_id": "inv_over_1", "status": "paid_over", "is_test": False}).json()["action"] == "payment_confirmed"
    assert pay_over.state == OrderPaymentStates.PAYMENT_STATE_CONFIRMED

    assert _deliver("evt_under_1", "invoice.underpaid", {"invoice_id": "inv_under_1", "status": "underpaid", "is_test": False}).json()["action"] == "payment_underpaid"
    assert pay_under.state == OrderPaymentStates.PAYMENT_STATE_FAILED
    assert pay_under.info_data["status"] == "underpaid"

    assert _deliver("evt_exp_1", "invoice.expired", {"invoice_id": "inv_exp_1", "status": "expired", "is_test": False}).json()["action"] == "payment_expired"
    assert pay_exp.state == OrderPaymentStates.PAYMENT_STATE_FAILED

    # H2 & R2-L1: invoice.paid_late prefers positive non-bool data.paid_late_at over occurred_at without mutating payment.state!
    resp_late_fact = _deliver(
        "evt_paid_late_1",
        "invoice.paid_late",
        {"invoice_id": "inv_exp_1", "paid_late_at": 1700000777, "is_test": False},
    )
    assert resp_late_fact.json()["action"] == "payment_paid_late_recorded"
    assert pay_exp.state == OrderPaymentStates.PAYMENT_STATE_FAILED
    assert pay_exp.info_data["paid_late_at"] == 1700000777
    assert len(pay_exp.order.logged_actions) == 1

    # Fallback to occurred_at when data.paid_late_at is absent or non-positive/bool.
    resp_late_fallback = _deliver(
        "evt_paid_late_2",
        "invoice.paid_late",
        {"invoice_id": "inv_exp_1", "paid_late_at": True, "is_test": False},
    )
    assert resp_late_fallback.json()["action"] == "payment_paid_late_recorded"
    assert pay_exp.info_data["paid_late_at"] == now

    assert _deliver("evt_canc_1", "invoice.cancelled", {"invoice_id": "inv_canc_1", "status": "cancelled", "is_test": False}).json()["action"] == "payment_canceled"
    assert pay_canc.state == OrderPaymentStates.PAYMENT_STATE_CANCELED

    # H2: Non-canonical "invoice.canceled" and "refund.completed" do NOT trigger state changes.
    pay_extra = _MockOrderPayment(order=order1, amount=Decimal("10.00"), state=OrderPaymentStates.PAYMENT_STATE_PENDING, info_data={"invoice_id": "inv_noncanon"})
    event.paymos_payments.append(pay_extra)
    assert _deliver("evt_nc_1", "invoice.canceled", {"invoice_id": "inv_noncanon"}).json()["action"] == "acknowledged"
    assert pay_extra.state == OrderPaymentStates.PAYMENT_STATE_PENDING

    # H2 & L3: Canonical refund webhooks (withdrawal.completed, withdrawal.completion_rewound, empty invoice_id not refund).
    assert _deliver(
        "evt_wdr_nonref",
        "withdrawal.completed",
        {"withdrawal_id": "wdr_ref_1", "invoice_id": "   ", "status": "completed", "is_test": False},
    ).json()["action"] == "acknowledged"
    assert refund_wdr.state == OrderRefundStates.REFUND_STATE_TRANSIT

    assert _deliver(
        "evt_wdr_ref_done",
        "withdrawal.completed",
        {"withdrawal_id": "wdr_ref_1", "invoice_id": "inv_live_1", "type": "refund", "status": "completed", "is_test": False},
    ).json()["action"] == "refund_completed"
    assert refund_wdr.state == OrderRefundStates.REFUND_STATE_DONE

    # H8: Late withdrawal.failed on DONE refund does NOT overwrite info["status"]!
    assert _deliver(
        "evt_wdr_late_fail",
        "withdrawal.failed",
        {"withdrawal_id": "wdr_ref_1", "invoice_id": "inv_live_1", "type": "refund", "status": "failed", "is_test": False},
    ).json()["action"] == "ignored_terminal_refund"
    assert refund_wdr.info_data["status"] == "completed"

    # H2: withdrawal.completion_rewound records signed/rewound without marking done.
    assert _deliver(
        "evt_wdr_rewound",
        "withdrawal.completion_rewound",
        {"withdrawal_id": "wdr_ref_2", "invoice_id": "inv_over_1", "type": "refund", "status": "signed", "is_test": False},
    ).json()["action"] == "refund_completion_rewound"
    assert refund_rewound.state == OrderRefundStates.REFUND_STATE_TRANSIT
    assert refund_rewound.info_data["status"] == "signed"
    assert refund_rewound.info_data["completion_rewound"] is True

    # H9: QuotaExceededException caught cleanly without 500!
    resp_quota = _deliver(
        "evt_quota_1",
        "invoice.paid",
        {"invoice_id": "inv_quota_1", "project_id": "prj_ev1", "status": "paid", "is_test": False},
    )
    assert resp_quota.status_code == 200
    assert resp_quota.json()["action"] == "quota_exceeded"
    assert pay_quota.info_data["quota_exceeded"] is True

    # H9 & B9-12: payment_not_found unmarks dedup and returns retryable 503 so retry after DB commit succeeds!
    resp_race1 = _deliver(
        "evt_race_1",
        "invoice.paid",
        {"invoice_id": "inv_late_commit", "project_id": "prj_ev1", "status": "paid", "is_test": False},
    )
    assert resp_race1.status_code == 503
    assert resp_race1.json()["code"] == "payment_not_found"

    late_committed = _MockOrderPayment(
        order=order1,
        amount=Decimal("15.00"),
        state=OrderPaymentStates.PAYMENT_STATE_PENDING,
        info_data={"invoice_id": "inv_late_commit", "currency": "USD", "is_test": False},
    )
    event.paymos_payments.append(late_committed)
    resp_race2 = _deliver(
        "evt_race_1",
        "invoice.paid",
        {"invoice_id": "inv_late_commit", "project_id": "prj_ev1", "status": "paid", "is_test": False},
    )
    assert resp_race2.status_code == 200
    assert resp_race2.json()["action"] == "payment_confirmed"
    assert late_committed.state == OrderPaymentStates.PAYMENT_STATE_CONFIRMED

    # B9-12: refund_not_found also unmarks dedup and returns retryable 503 so retry after DB commit succeeds!
    resp_ref_race1 = _deliver(
        "evt_ref_race_1",
        "withdrawal.completed",
        {
            "withdrawal_id": "wdr_late_ref",
            "invoice_id": "inv_late_commit",
            "external_order_id": "refund-ev1-ORD1-R-9",
            "type": "refund",
            "project_id": "prj_ev1",
            "status": "completed",
            "is_test": False,
        },
    )
    assert resp_ref_race1.status_code == 503
    assert resp_ref_race1.json()["code"] == "refund_not_found"

    late_refund = _MockOrderRefund(
        order=order1,
        payment=late_committed,
        amount=Decimal("15.00"),
        state=OrderRefundStates.REFUND_STATE_TRANSIT,
        info_data={
            "withdrawal_id": "wdr_late_ref",
            "invoice_id": "inv_late_commit",
            "external_order_id": "refund-ev1-ORD1-R-9",
            "is_test": False,
        },
    )
    event.paymos_refunds.append(late_refund)
    resp_ref_race2 = _deliver(
        "evt_ref_race_1",
        "withdrawal.completed",
        {
            "withdrawal_id": "wdr_late_ref",
            "invoice_id": "inv_late_commit",
            "external_order_id": "refund-ev1-ORD1-R-9",
            "type": "refund",
            "project_id": "prj_ev1",
            "status": "completed",
            "is_test": False,
        },
    )
    assert resp_ref_race2.status_code == 200
    assert resp_ref_race2.json()["action"] == "refund_completed"
    assert late_refund.state == OrderRefundStates.REFUND_STATE_DONE

    # H9: Event-scoped dedup allows same event_id across two distinct events independently.
    event2 = _MockEvent(
        slug="ev2",
        pk=20,
        currency="USD",
        settings={
            "payment_paymos_project_id": "prj_ev2",
            "payment_paymos_webhook_secret": primary_secret,
            "payment_paymos_previous_webhook_secret": previous_secret,
        },
    )
    pay_ev2 = _MockOrderPayment(
        order=_MockOrder(code="E2", event=event2),
        amount=Decimal("20.00"),
        state=OrderPaymentStates.PAYMENT_STATE_PENDING,
        info_data={"invoice_id": "inv_ev2_1", "currency": "USD", "is_test": False},
    )
    event2.paymos_payments.append(pay_ev2)
    resp_ev2 = _deliver(
        "evt_live_paid_1",  # Same event_id as event 1, different event scope + rotated previous_secret!
        "invoice.paid",
        {"invoice_id": "inv_ev2_1", "project_id": "prj_ev2", "status": "paid", "is_test": False},
        secret=previous_secret,
        target_event=event2,
    )
    assert resp_ev2.json()["action"] == "payment_confirmed"
    assert pay_ev2.state == OrderPaymentStates.PAYMENT_STATE_CONFIRMED


def test_env_isolation_rejects_mismatched_keys_and_missing_or_nonbool_is_test() -> None:
    live_key = _synth_live_key("envlive")
    live_secret = _synth_live_secret("envlive")
    secret = "whsec_env_isolation_pretix"
    now = 1700000000

    # 1. Sandbox pk_test_* key MUST be forbidden when event.testmode=False
    sandbox_in_live_event = _MockEvent(
        slug="prod2026",
        currency="USD",
        testmode=False,
        settings={
            "payment_paymos_project_id": "prj_prod",
            "payment_paymos_api_key": "pk_test_wrong_live",
            "payment_paymos_api_secret": "sk_test_wrong_live",
            "payment_paymos_webhook_secret": secret,
        },
    )
    sb_in_live_provider = PaymosPaymentProvider(sandbox_in_live_event)
    assert sb_in_live_provider.is_allowed(None, total=Decimal("50.00")) is False
    assert sb_in_live_provider.order_change_allowed(_MockOrder(code="P1", testmode=False, pending_sum=Decimal("50.00"))) is False
    with pytest.raises(ValidationError, match="Sandbox Paymos API keys"):
        sb_in_live_provider.settings_form_clean(
            {
                "payment_paymos_project_id": "prj_prod",
                "payment_paymos_api_key": "pk_test_wrong_live",
                "payment_paymos_api_secret": "sk_test_wrong_live",
                "payment_paymos_webhook_secret": secret,
            }
        )
    with pytest.raises(PaymentException, match="Sandbox Paymos API keys"):
        sb_in_live_provider.execute_payment(
            None,
            _MockOrderPayment(order=_MockOrder(code="P1", testmode=False), amount=Decimal("50.00")),
        )

    # 2. Live pk_live_* key MUST be forbidden in settings_form_clean when event.testmode=True
    live_in_test_event = _MockEvent(
        slug="test2026",
        currency="USD",
        testmode=True,
        settings={
            "payment_paymos_project_id": "prj_test",
            "payment_paymos_api_key": live_key,
            "payment_paymos_api_secret": live_secret,
            "payment_paymos_webhook_secret": secret,
        },
    )
    live_in_test_provider = PaymosPaymentProvider(live_in_test_event)
    with pytest.raises(ValidationError, match="Live Paymos API keys"):
        live_in_test_provider.settings_form_clean(
            {
                "payment_paymos_project_id": "prj_test",
                "payment_paymos_api_key": live_key,
                "payment_paymos_api_secret": live_secret,
                "payment_paymos_webhook_secret": secret,
            }
        )

    # 3. Live pk_live_* key is accepted when event.testmode=False
    live_event = _MockEvent(
        slug="live2026",
        pk=42,
        currency="USD",
        testmode=False,
        settings={
            "payment_paymos_project_id": "prj_live_42",
            "payment_paymos_api_key": live_key,
            "payment_paymos_api_secret": live_secret,
            "payment_paymos_webhook_secret": secret,
        },
    )
    live_provider = PaymosPaymentProvider(live_event)
    assert live_provider.is_allowed(None, total=Decimal("50.00")) is True
    live_provider.settings_form_clean(
        {
            "payment_paymos_project_id": "prj_live_42",
            "payment_paymos_api_key": live_key,
            "payment_paymos_api_secret": live_secret,
            "payment_paymos_webhook_secret": secret,
        }
    )

    # 4. Webhook missing, None, int, or string data["is_test"] MUST fail closed with HTTP 400 and NEVER call payment.confirm()
    order_live = _MockOrder(code="LIVE1", event=live_event, testmode=False)
    pay_live = _MockOrderPayment(
        order=order_live,
        amount=Decimal("50.00"),
        state=OrderPaymentStates.PAYMENT_STATE_PENDING,
        info_data={"invoice_id": "inv_live_42", "currency": "USD", "is_test": False},
    )
    refund_live = _MockOrderRefund(
        order=order_live,
        payment=pay_live,
        amount=Decimal("50.00"),
        state=OrderRefundStates.REFUND_STATE_TRANSIT,
        info_data={"withdrawal_id": "wdr_live_42", "invoice_id": "inv_live_42", "is_test": False},
    )
    # Historical pending sandbox payment left over after switching event from testmode=True to testmode=False
    pay_stale_sandbox = _MockOrderPayment(
        order=_MockOrder(code="SBX1", event=live_event, testmode=True),
        amount=Decimal("50.00"),
        state=OrderPaymentStates.PAYMENT_STATE_PENDING,
        info_data={"invoice_id": "inv_sb_stale_42", "currency": "USD", "is_test": True},
    )
    live_event.paymos_payments = [pay_live, pay_stale_sandbox]
    live_event.paymos_refunds = [refund_live]

    view = PaymosWebhookView.as_view(now_seconds=now, deduplicator=EventDeduplicator())

    def _post(event_id: str, event_type: str, data: dict[str, Any]) -> Any:
        raw = json.dumps(
            {
                "event_id": event_id,
                "event_type": event_type,
                "version": 1,
                "occurred_at": now,
                "data": data,
            }
        ).encode("utf-8")
        sig = build_webhook_signature_header(secret, now, raw)
        return view(
            _MockHttpRequest(
                method="POST",
                body=raw,
                headers={"X-Webhook-Signature": sig},
                event=live_event,
            )
        )

    bad_is_test_cases: list[tuple[str, dict[str, Any]]] = [
        ("missing", {"invoice_id": "inv_live_42", "project_id": "prj_live_42", "status": "paid"}),
        ("none", {"invoice_id": "inv_live_42", "project_id": "prj_live_42", "status": "paid", "is_test": None}),
        ("int_0", {"invoice_id": "inv_live_42", "project_id": "prj_live_42", "status": "paid", "is_test": 0}),
        ("int_1", {"invoice_id": "inv_live_42", "project_id": "prj_live_42", "status": "paid", "is_test": 1}),
        ("str_false", {"invoice_id": "inv_live_42", "project_id": "prj_live_42", "status": "paid", "is_test": "false"}),
        ("str_true", {"invoice_id": "inv_live_42", "project_id": "prj_live_42", "status": "paid", "is_test": "true"}),
    ]
    for idx, (label, payload_data) in enumerate(bad_is_test_cases):
        resp = _post(f"evt_bad_istest_{idx}_{label}", "invoice.paid", payload_data)
        assert resp.status_code == 400, f"Expected 400 for {label}, got {resp.status_code}"
        assert resp.json()["code"] == "invalid_payload"
        assert pay_live.confirm_calls == 0
        assert pay_live.state == OrderPaymentStates.PAYMENT_STATE_PENDING

    # Refund withdrawal.completed with missing/None is_test also fails closed with HTTP 400
    resp_ref_missing = _post(
        "evt_ref_missing_istest",
        "withdrawal.completed",
        {"withdrawal_id": "wdr_live_42", "invoice_id": "inv_live_42", "type": "refund", "status": "completed"},
    )
    assert resp_ref_missing.status_code == 400
    assert resp_ref_missing.json()["code"] == "invalid_payload"
    assert refund_live.done_calls == 0

    # 5. Inconsistent expected_test_flags (stale sandbox payment on live event) blocks BOTH is_test=True and is_test=False!
    for idx, flag in enumerate((True, False)):
        resp_stale = _post(
            f"evt_stale_sb_{idx}",
            "invoice.paid",
            {
                "invoice_id": "inv_sb_stale_42",
                "project_id": "prj_live_42",
                "status": "paid",
                "is_test": flag,
            },
        )
        assert resp_stale.json()["action"] == "binding_mismatch"
        assert pay_stale_sandbox.confirm_calls == 0
        assert pay_stale_sandbox.state == OrderPaymentStates.PAYMENT_STATE_PENDING


def test_a10_03_cancel_and_refund_enforce_strict_environment_and_boolean_is_test() -> None:
    live_key = _synth_live_key("a1003")
    live_secret = _synth_live_secret("a1003")
    api_calls: list[str] = []
    refund_response_is_test: list[Any] = [False]

    class _StrictEnvHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8")) if raw else {}
            api_calls.append(self.path)
            if self.path == "/v1/refunds":
                payload: dict[str, Any] = {
                    "withdrawal_id": "wdr_a1003_1",
                    "invoice_id": body["invoice_id"],
                    "mode": body["mode"],
                    "amount": "50.00",
                    "currency": "USDT",
                    "network": "TON",
                    "status": "created",
                }
                val = refund_response_is_test[0]
                if val is not _OMIT:
                    payload["is_test"] = val
                data = json.dumps(payload).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                data = json.dumps({"invoice_id": "inv_a1003", "status": "cancelled"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

    _OMIT = object()

    with _MockPaymosServer(_StrictEnvHandler) as srv:
        live_event = _MockEvent(
            slug="livea10",
            currency="USD",
            testmode=False,
            settings={
                "payment_paymos_project_id": "prj_a10",
                "payment_paymos_api_key": live_key,
                "payment_paymos_api_secret": live_secret,
                "payment_paymos_webhook_secret": "whsec_a10",
            },
        )
        live_provider = PaymosPaymentProvider(live_event, api_base_url=srv.base_url, allow_loopback_http=True)

        # 1. cancel_payment rejects testmode order and mismatched/non-bool stored info["is_test"] BEFORE calling API
        for bad_payment in (
            _MockOrderPayment(
                order=_MockOrder(code="TM1", testmode=True),
                amount=Decimal("50.00"),
                state=OrderPaymentStates.PAYMENT_STATE_PENDING,
                info_data={"invoice_id": "inv_sb_1", "is_test": False},
            ),
            _MockOrderPayment(
                order=_MockOrder(code="TM2", testmode=False),
                amount=Decimal("50.00"),
                state=OrderPaymentStates.PAYMENT_STATE_PENDING,
                info_data={"invoice_id": "inv_sb_2", "is_test": True},
            ),
            _MockOrderPayment(
                order=_MockOrder(code="TM3", testmode=False),
                amount=Decimal("50.00"),
                state=OrderPaymentStates.PAYMENT_STATE_PENDING,
                info_data={"invoice_id": "inv_sb_3", "is_test": "false"},
            ),
        ):
            with pytest.raises(PaymentException):
                live_provider.cancel_payment(bad_payment)
        assert api_calls == []

        # 2. cancel_payment rejects live key when event.testmode=True BEFORE calling API
        test_event_live_key = _MockEvent(
            slug="testa10",
            currency="USD",
            testmode=True,
            settings=dict(live_event.settings),
        )
        bad_ev_provider = PaymosPaymentProvider(test_event_live_key, api_base_url=srv.base_url, allow_loopback_http=True)
        with pytest.raises(PaymentException, match="Live Paymos API keys"):
            bad_ev_provider.cancel_payment(
                _MockOrderPayment(
                    order=_MockOrder(code="TM4", testmode=True),
                    amount=Decimal("50.00"),
                    state=OrderPaymentStates.PAYMENT_STATE_PENDING,
                    info_data={"invoice_id": "inv_sb_4", "is_test": False},
                )
            )
        assert api_calls == []

        # 3. execute_refund rejects testmode order and mismatched/non-bool payment_info["is_test"] BEFORE calling API
        for bad_pay_for_refund in (
            _MockOrderPayment(
                order=_MockOrder(code="RF1", testmode=True),
                amount=Decimal("50.00"),
                state=OrderPaymentStates.PAYMENT_STATE_CONFIRMED,
                info_data={"invoice_id": "inv_rf_1", "is_test": False},
            ),
            _MockOrderPayment(
                order=_MockOrder(code="RF2", testmode=False),
                amount=Decimal("50.00"),
                state=OrderPaymentStates.PAYMENT_STATE_CONFIRMED,
                info_data={"invoice_id": "inv_rf_2", "is_test": True},
            ),
            _MockOrderPayment(
                order=_MockOrder(code="RF3", testmode=False),
                amount=Decimal("50.00"),
                state=OrderPaymentStates.PAYMENT_STATE_CONFIRMED,
                info_data={"invoice_id": "inv_rf_3", "is_test": "false"},
            ),
        ):
            bad_ref = _MockOrderRefund(order=bad_pay_for_refund.order, payment=bad_pay_for_refund, amount=Decimal("50.00"))
            with pytest.raises(PaymentException):
                live_provider.execute_refund(bad_ref)
        assert api_calls == []

        # 4. execute_refund rejects missing, non-bool ("false", 0, None), or mismatched (True) result["is_test"]
        good_live_order = _MockOrder(code="RFOK", testmode=False)
        good_live_pay = _MockOrderPayment(
            order=good_live_order,
            amount=Decimal("50.00"),
            state=OrderPaymentStates.PAYMENT_STATE_CONFIRMED,
            info_data={"invoice_id": "inv_rf_ok", "is_test": False},
        )
        for bad_val in (_OMIT, None, "false", 0, 1, True):
            refund_response_is_test[0] = bad_val
            ref = _MockOrderRefund(order=good_live_order, payment=good_live_pay, amount=Decimal("50.00"))
            with pytest.raises(PaymentException, match="environment"):
                live_provider.execute_refund(ref)
            assert ref.state == OrderRefundStates.REFUND_STATE_CREATED

        # 5. Strict boolean False succeeds for live refund
        refund_response_is_test[0] = False
        ok_ref = _MockOrderRefund(order=good_live_order, payment=good_live_pay, amount=Decimal("50.00"))
        live_provider.execute_refund(ok_ref)
        assert ok_ref.state == OrderRefundStates.REFUND_STATE_TRANSIT
        assert ok_ref.info_data["is_test"] is False


def test_r9_a6_07_terminal_payments_never_reopen_or_mutate_status_on_paid_webhooks() -> None:
    secret = "whsec_r9a607_pretix"
    now = 1700000000
    event = _MockEvent(
        slug="conf_r9a607",
        pk=77,
        currency="USD",
        testmode=True,
        settings={
            "payment_paymos_project_id": "prj_r9a607",
            "payment_paymos_api_key": "pk_test_r9a607",
            "payment_paymos_webhook_secret": secret,
        },
    )

    cases = [
        (
            "inv_r9a607_failed",
            OrderPaymentStates.PAYMENT_STATE_FAILED,
            "expired",
        ),
        (
            "inv_r9a607_canceled",
            OrderPaymentStates.PAYMENT_STATE_CANCELED,
            "cancelled",
        ),
        (
            "inv_r9a607_refunded",
            OrderPaymentStates.PAYMENT_STATE_REFUNDED,
            "refunded",
        ),
    ]
    payments_by_inv: dict[str, _MockOrderPayment] = {}
    for idx, (inv_id, state, initial_status) in enumerate(cases, start=1):
        pay = _MockOrderPayment(
            order=_MockOrder(code=f"TERM{idx}", event=event, testmode=True),
            amount=Decimal("42.00"),
            state=state,
            info_data={
                "invoice_id": inv_id,
                "currency": "USD",
                "status": initial_status,
                "is_test": True,
            },
        )
        payments_by_inv[inv_id] = pay
        event.paymos_payments.append(pay)

    view = PaymosWebhookView.as_view(now_seconds=now, deduplicator=EventDeduplicator())

    def _post(event_id: str, event_type: str, data: dict[str, Any], *, target_view: Any = view) -> Any:
        raw = json.dumps(
            {
                "event_id": event_id,
                "event_type": event_type,
                "version": 1,
                "occurred_at": now,
                "data": data,
            }
        ).encode("utf-8")
        sig = build_webhook_signature_header(secret, now, raw)
        return target_view(
            _MockHttpRequest(
                method="POST",
                body=raw,
                headers={"X-Webhook-Signature": sig},
                event=event,
            )
        )

    for inv_id, expected_state, initial_status in cases:
        payment = payments_by_inv[inv_id]
        for event_type, payload_status in (("invoice.paid", "paid"), ("invoice.paid_over", "paid_over")):
            event_id = f"evt_{inv_id}_{payload_status}"
            payload_data = {
                "invoice_id": inv_id,
                "project_id": "prj_r9a607",
                "status": payload_status,
                "is_test": True,
                "order": {"amount": "42.00", "currency": "USD"},
                "payment": {"network": "TON", "currency": "USDT"},
            }
            resp = _post(event_id, event_type, payload_data)
            assert resp.status_code == 200
            assert resp.json() == {
                "received": True,
                "duplicate": False,
                "action": "ignored_terminal_payment",
            }
            assert payment.state == expected_state
            assert payment.confirm_calls == 0
            assert payment.info_data["status"] == initial_status
            assert payment.info_data["settled_after_terminal"] is True
            assert event_id in payment.info_data["processed_event_ids"]
            assert "network" not in payment.info_data

            # Multi-worker redelivery (fresh EventDeduplicator) hits DB-persisted processed_event_ids
            fresh_view = PaymosWebhookView.as_view(now_seconds=now, deduplicator=EventDeduplicator())
            dup_resp = _post(event_id, event_type, payload_data, target_view=fresh_view)
            assert dup_resp.status_code == 200
            assert dup_resp.json() == {
                "received": True,
                "duplicate": True,
                "action": "duplicate_event",
            }
            assert payment.confirm_calls == 0


def test_r9_a6_08_foreign_refunds_return_200_while_local_event_refund_races_still_return_503() -> None:
    secret = "whsec_r9a608_pretix"
    now = 1700000000
    event = _MockEvent(
        slug="ev1",
        pk=88,
        currency="USD",
        testmode=True,
        settings={
            "payment_paymos_project_id": "prj_shared",
            "payment_paymos_api_key": "pk_test_shared",
            "payment_paymos_webhook_secret": secret,
        },
    )
    local_order = _MockOrder(code="LOC1", event=event, testmode=True)
    local_payment = _MockOrderPayment(
        order=local_order,
        amount=Decimal("25.00"),
        state=OrderPaymentStates.PAYMENT_STATE_CONFIRMED,
        info_data={"invoice_id": "inv_local_ev1", "currency": "USD", "is_test": True},
    )
    event.paymos_payments.append(local_payment)

    dedup = EventDeduplicator()
    view = PaymosWebhookView.as_view(now_seconds=now, deduplicator=dedup)

    def _post(event_id: str, event_type: str, data: dict[str, Any]) -> Any:
        raw = json.dumps(
            {
                "event_id": event_id,
                "event_type": event_type,
                "version": 1,
                "occurred_at": now,
                "data": data,
            }
        ).encode("utf-8")
        sig = build_webhook_signature_header(secret, now, raw)
        return view(
            _MockHttpRequest(
                method="POST",
                body=raw,
                headers={"X-Webhook-Signature": sig},
                event=event,
            )
        )

    # 1. Foreign refunds across all refund withdrawal event types (other event, other CMS, slug prefix collision)
    foreign_cases = [
        ("evt_for_1", "withdrawal.completed", "completed", "inv_other_store", "wc-refund-101"),
        ("evt_for_2", "withdrawal.failed", "failed", "inv_other_ev2", "refund-ev2-ORD1-R-1"),
        ("evt_for_3", "withdrawal.cancelled", "cancelled", "inv_other_ev10", "refund-ev10-ORD1-R-1"),
        ("evt_for_4", "withdrawal.completion_rewound", "signed", "inv_other_dash", None),
    ]
    for eid, etype, status_val, foreign_inv, foreign_ext in foreign_cases:
        payload: dict[str, Any] = {
            "withdrawal_id": f"wdr_{eid}",
            "invoice_id": foreign_inv,
            "type": "refund",
            "project_id": "prj_shared",
            "status": status_val,
            "is_test": True,
        }
        if foreign_ext is not None:
            payload["external_order_id"] = foreign_ext

        resp = _post(eid, etype, payload)
        assert resp.status_code == 200, f"Expected 200 for foreign refund {eid}"
        assert resp.json() == {
            "received": True,
            "duplicate": False,
            "action": "ignored_foreign_refund",
        }

        # Dedup MUST remain marked for foreign refunds so redelivery is immediately deduplicated
        resp_dup = _post(eid, etype, payload)
        assert resp_dup.status_code == 200
        assert resp_dup.json() == {"received": True, "duplicate": True}

    # 2. Dashboard-initiated refund on a local invoice (no refund-{slug}- prefix) -> HTTP 200 + dedup kept!
    dash_payload = {
        "withdrawal_id": "wdr_local_dash_1",
        "invoice_id": "inv_local_ev1",
        "external_order_id": "dashboard-refund-local",
        "mode": "full",
        "type": "refund",
        "project_id": "prj_shared",
        "status": "completed",
        "is_test": True,
    }
    resp_dash_200 = _post("evt_local_dash_1", "withdrawal.completed", dash_payload)
    assert resp_dash_200.status_code == 200
    assert resp_dash_200.json() == {
        "received": True,
        "duplicate": False,
        "action": "observed_external_refund",
    }
    resp_dash_dup = _post("evt_local_dash_1", "withdrawal.completed", dash_payload)
    assert resp_dash_dup.status_code == 200
    assert resp_dash_dup.json() == {"received": True, "duplicate": True}

    # 3. Same-event refund commit race identified by refund-{event.slug}- prefix -> retryable 503 + retry succeeds
    prefix_race_payload = {
        "withdrawal_id": "wdr_prefix_race_1",
        "invoice_id": "inv_local_ev1",
        "external_order_id": "refund-ev1-LOC1-R-1",
        "mode": "full",
        "type": "refund",
        "project_id": "prj_shared",
        "status": "completed",
        "is_test": True,
    }
    resp_prefix_503 = _post("evt_prefix_race_1", "withdrawal.completed", prefix_race_payload)
    assert resp_prefix_503.status_code == 503
    assert resp_prefix_503.json()["code"] == "refund_not_found"

    committed_refund = _MockOrderRefund(
        order=local_order,
        payment=local_payment,
        amount=Decimal("25.00"),
        state=OrderRefundStates.REFUND_STATE_TRANSIT,
        info_data={
            "withdrawal_id": "wdr_prefix_race_1",
            "invoice_id": "inv_local_ev1",
            "external_order_id": "refund-ev1-LOC1-R-1",
            "is_test": True,
        },
    )
    event.paymos_refunds.append(committed_refund)
    resp_ok = _post("evt_prefix_race_1", "withdrawal.completed", prefix_race_payload)
    assert resp_ok.status_code == 200
    assert resp_ok.json()["action"] == "refund_completed"
    assert committed_refund.state == OrderRefundStates.REFUND_STATE_DONE


def test_r10_a4_02_overpayment_refunds_foreign_invoices_and_terminal_cross_mutations() -> None:
    secret = "whsec_r10a402_pretix"
    now = 1700000000
    event = _MockEvent(
        slug="ev10",
        pk=102,
        currency="USD",
        testmode=True,
        settings={
            "payment_paymos_project_id": "prj_ev10",
            "payment_paymos_api_key": "pk_test_ev10",
            "payment_paymos_webhook_secret": secret,
        },
    )
    order = _MockOrder(code="ORD10", event=event, testmode=True)
    pay_canceled = _MockOrderPayment(
        order=order,
        amount=Decimal("30.00"),
        local_id=1,
        state=OrderPaymentStates.PAYMENT_STATE_CANCELED,
        info_data={"invoice_id": "inv_canc_10", "status": "cancelled", "currency": "USD", "is_test": True},
    )
    pay_failed = _MockOrderPayment(
        order=order,
        amount=Decimal("30.00"),
        local_id=2,
        state=OrderPaymentStates.PAYMENT_STATE_FAILED,
        info_data={"invoice_id": "inv_fail_10", "status": "expired", "currency": "USD", "is_test": True},
    )
    pay_confirmed = _MockOrderPayment(
        order=order,
        amount=Decimal("30.00"),
        local_id=3,
        state=OrderPaymentStates.PAYMENT_STATE_CONFIRMED,
        info_data={"invoice_id": "inv_conf_10", "status": "paid", "currency": "USD", "is_test": True},
    )
    ref_failed = _MockOrderRefund(
        order=order,
        payment=pay_confirmed,
        amount=Decimal("30.00"),
        local_id=1,
        state=OrderRefundStates.REFUND_STATE_FAILED,
        info_data={"withdrawal_id": "wdr_fail_10", "invoice_id": "inv_conf_10", "status": "failed", "is_test": True},
    )
    ref_canceled = _MockOrderRefund(
        order=order,
        payment=pay_confirmed,
        amount=Decimal("30.00"),
        local_id=2,
        state=OrderRefundStates.REFUND_STATE_CANCELED,
        info_data={"withdrawal_id": "wdr_canc_10", "invoice_id": "inv_conf_10", "status": "cancelled", "is_test": True},
    )
    event.paymos_payments = [pay_canceled, pay_failed, pay_confirmed]
    event.paymos_refunds = [ref_failed, ref_canceled]

    view = PaymosWebhookView.as_view(now_seconds=now, deduplicator=EventDeduplicator())

    def _post(event_id: str, event_type: str, data: dict[str, Any]) -> Any:
        raw = json.dumps(
            {
                "event_id": event_id,
                "event_type": event_type,
                "version": 1,
                "occurred_at": now,
                "data": data,
            }
        ).encode("utf-8")
        sig = build_webhook_signature_header(secret, now, raw)
        return view(
            _MockHttpRequest(
                method="POST",
                body=raw,
                headers={"X-Webhook-Signature": sig},
                event=event,
            )
        )

    # 1. Overpayment refund on local invoice (even carrying refund-{slug}- prefix) -> HTTP 200 + dedup kept!
    overpay_data = {
        "withdrawal_id": "wdr_overpay_10",
        "invoice_id": "inv_conf_10",
        "external_order_id": "refund-ev10-ORD10-R-9",
        "mode": "overpayment",
        "type": "refund",
        "project_id": "prj_ev10",
        "status": "completed",
        "is_test": True,
    }
    resp_op = _post("evt_overpay_10", "withdrawal.completed", overpay_data)
    assert resp_op.status_code == 200
    assert resp_op.json()["action"] == "observed_external_refund"
    assert _post("evt_overpay_10", "withdrawal.completed", overpay_data).json() == {
        "received": True,
        "duplicate": True,
    }

    # 2. Foreign invoice.* (wrong project_id OR foreign event external_order_id) -> HTTP 200 ignored_foreign_invoice + dedup kept
    for eid, etype, inv_data in (
        (
            "evt_foreign_inv_prj",
            "invoice.paid",
            {
                "invoice_id": "inv_other_prj",
                "project_id": "prj_other_999",
                "status": "paid",
                "is_test": True,
                "order": {"external_id": "ev10-ORD99-P-1", "amount": "30.00", "currency": "USD"},
            },
        ),
        (
            "evt_foreign_inv_slug",
            "invoice.expired",
            {
                "invoice_id": "inv_other_ev2",
                "project_id": "prj_ev10",
                "status": "expired",
                "is_test": True,
                "order": {"external_id": "ev2-ORD99-P-1", "amount": "30.00", "currency": "USD"},
            },
        ),
        (
            "evt_foreign_inv_canc",
            "invoice.cancelled",
            {
                "invoice_id": "inv_other_woo",
                "project_id": "prj_ev10",
                "status": "cancelled",
                "is_test": True,
                "order": {"external_id": "woo-order-77", "amount": "30.00", "currency": "USD"},
            },
        ),
    ):
        resp_fi = _post(eid, etype, inv_data)
        assert resp_fi.status_code == 200, eid
        assert resp_fi.json()["action"] == "ignored_foreign_invoice", eid
        assert _post(eid, etype, inv_data).json() == {"received": True, "duplicate": True}, eid

    # Genuine same-event invoice commit race -> STILL returns retryable 503!
    resp_race_inv = _post(
        "evt_same_ev_inv_race",
        "invoice.paid",
        {
            "invoice_id": "inv_race_ev10",
            "project_id": "prj_ev10",
            "status": "paid",
            "is_test": True,
            "order": {"external_id": "ev10-ORD99-P-1", "amount": "30.00", "currency": "USD"},
        },
    )
    assert resp_race_inv.status_code == 503
    assert resp_race_inv.json()["code"] == "payment_not_found"

    # 3. Terminal cross-mutation guards:
    # (a) withdrawal.completed MUST NOT reopen FAILED or CANCELED refund
    for eid, wdr_id, ref_obj, expected_state, expected_status in (
        ("evt_reopen_fail_ref", "wdr_fail_10", ref_failed, OrderRefundStates.REFUND_STATE_FAILED, "failed"),
        ("evt_reopen_canc_ref", "wdr_canc_10", ref_canceled, OrderRefundStates.REFUND_STATE_CANCELED, "cancelled"),
    ):
        resp_rf = _post(
            eid,
            "withdrawal.completed",
            {
                "withdrawal_id": wdr_id,
                "invoice_id": "inv_conf_10",
                "type": "refund",
                "project_id": "prj_ev10",
                "status": "completed",
                "is_test": True,
            },
        )
        assert resp_rf.status_code == 200
        assert resp_rf.json()["action"] == "ignored_terminal_refund"
        assert ref_obj.state == expected_state
        assert ref_obj.done_calls == 0
        assert ref_obj.info_data["status"] == expected_status

    # (b) invoice.expired / invoice.underpaid MUST NOT overwrite CANCELED payment -> FAILED
    for eid, etype, pstatus in (
        ("evt_exp_on_canc", "invoice.expired", "expired"),
        ("evt_under_on_canc", "invoice.underpaid", "underpaid"),
    ):
        resp_pc = _post(
            eid,
            etype,
            {"invoice_id": "inv_canc_10", "project_id": "prj_ev10", "status": pstatus, "is_test": True},
        )
        assert resp_pc.status_code == 200
        assert resp_pc.json()["action"] == "ignored_terminal_payment"
        assert pay_canceled.state == OrderPaymentStates.PAYMENT_STATE_CANCELED
        assert pay_canceled.fail_calls == 0
        assert pay_canceled.info_data["status"] == "cancelled"

    # (c) invoice.cancelled MUST NOT overwrite FAILED payment -> CANCELED
    resp_pf = _post(
        "evt_canc_on_fail",
        "invoice.cancelled",
        {"invoice_id": "inv_fail_10", "project_id": "prj_ev10", "status": "cancelled", "is_test": True},
    )
    assert resp_pf.status_code == 200
    assert resp_pf.json()["action"] == "ignored_terminal_payment"
    assert pay_failed.state == OrderPaymentStates.PAYMENT_STATE_FAILED
    assert pay_failed.info_data["status"] == "expired"


def test_r10_a4_09_whsec_prefix_parity_in_redactor_payment_and_views() -> None:
    from pretix_paymos.redactor import (
        KeyEnvironment,
        classify_webhook_secret_environment,
        validate_webhook_secret,
    )

    live_key = _synth_live_key("r10whsec")
    live_secret = _synth_live_secret("r10whsec")
    now = 1700000000

    assert classify_webhook_secret_environment("whsec_live_1") == KeyEnvironment.LIVE
    assert classify_webhook_secret_environment("whsec_test_1") == KeyEnvironment.SANDBOX
    assert classify_webhook_secret_environment("whsec_generic_1") is None

    validate_webhook_secret("whsec_live_1", expected_environment=KeyEnvironment.LIVE)
    validate_webhook_secret("whsec_test_1", expected_environment=KeyEnvironment.SANDBOX)
    validate_webhook_secret("whsec_generic_1", expected_environment=KeyEnvironment.LIVE)
    validate_webhook_secret("whsec_generic_1", expected_environment=KeyEnvironment.SANDBOX)
    with pytest.raises(ValueError, match="Webhook secret prefix"):
        validate_webhook_secret("whsec_test_1", expected_environment=KeyEnvironment.LIVE)
    with pytest.raises(ValueError, match="Webhook secret prefix"):
        validate_webhook_secret("whsec_live_1", expected_environment=KeyEnvironment.SANDBOX)

    # 1. settings_form_clean & _validated_key_metadata_or_none enforce whsec_live_/whsec_test_ parity
    live_event = _MockEvent(
        slug="live_whsec",
        currency="USD",
        testmode=False,
        settings={
            "payment_paymos_project_id": "prj_live_w",
            "payment_paymos_api_key": live_key,
            "payment_paymos_api_secret": live_secret,
            "payment_paymos_webhook_secret": "whsec_test_wrong",
        },
    )
    live_provider = PaymosPaymentProvider(live_event)
    assert live_provider._validated_key_metadata_or_none() is None
    assert live_provider.is_allowed(None, total=Decimal("10.00")) is False
    with pytest.raises(ValidationError, match="Webhook secret prefix"):
        live_provider.settings_form_clean(
            {
                "payment_paymos_project_id": "prj_live_w",
                "payment_paymos_api_key": live_key,
                "payment_paymos_api_secret": live_secret,
                "payment_paymos_webhook_secret": "whsec_test_wrong",
            }
        )
    with pytest.raises(ValidationError, match="Webhook secret prefix"):
        live_provider.settings_form_clean(
            {
                "payment_paymos_project_id": "prj_live_w",
                "payment_paymos_api_key": live_key,
                "payment_paymos_api_secret": live_secret,
                "payment_paymos_webhook_secret": "whsec_live_ok",
                "payment_paymos_previous_webhook_secret": "whsec_test_prev_wrong",
            }
        )

    # Generic unprefixed whsec_* and matching whsec_live_* pass settings_form_clean and is_allowed
    for ok_secret in ("whsec_live_ok", "whsec_generic_ok"):
        live_event.settings["payment_paymos_webhook_secret"] = ok_secret
        live_provider.settings_form_clean(
            {
                "payment_paymos_project_id": "prj_live_w",
                "payment_paymos_api_key": live_key,
                "payment_paymos_api_secret": live_secret,
                "payment_paymos_webhook_secret": ok_secret,
            }
        )
        assert live_provider.is_allowed(None, total=Decimal("10.00")) is True

    # Sandbox event rejects whsec_live_*
    sbx_event = _MockEvent(
        slug="sbx_whsec",
        currency="USD",
        testmode=True,
        settings={
            "payment_paymos_project_id": "prj_sbx_w",
            "payment_paymos_api_key": "pk_test_sbx",
            "payment_paymos_api_secret": "sk_test_sbx",
            "payment_paymos_webhook_secret": "whsec_live_wrong",
        },
    )
    sbx_provider = PaymosPaymentProvider(sbx_event)
    assert sbx_provider._validated_key_metadata_or_none() is None
    assert sbx_provider.is_allowed(None, total=Decimal("10.00")) is False

    # 2. PaymosWebhookView rejects mismatched primary/previous whsec_* with uniform 401 BEFORE dedup
    dedup = EventDeduplicator()
    view = PaymosWebhookView.as_view(now_seconds=now, deduplicator=dedup)
    live_event.settings["payment_paymos_webhook_secret"] = "whsec_test_wrong"
    raw = json.dumps(
        {
            "event_id": "evt_whsec_mismatch_1",
            "event_type": "invoice.confirming",
            "version": 1,
            "occurred_at": now,
            "data": {"invoice_id": "inv_1", "is_test": False},
        }
    ).encode("utf-8")
    sig = build_webhook_signature_header("whsec_test_wrong", now, raw)
    resp = view(
        _MockHttpRequest(
            method="POST",
            body=raw,
            headers={"X-Webhook-Signature": sig},
            event=live_event,
        )
    )
    assert resp.status_code == 401
    assert resp.json()["code"] == "invalid_signature"
    assert dedup.seen("acme:live_whsec:1:evt_whsec_mismatch_1") is False

    # Previous secret mismatch is also rejected with 401
    live_event.settings["payment_paymos_webhook_secret"] = "whsec_live_ok"
    live_event.settings["payment_paymos_previous_webhook_secret"] = "whsec_test_prev_wrong"
    sig_ok = build_webhook_signature_header("whsec_live_ok", now, raw)
    resp_prev = view(
        _MockHttpRequest(
            method="POST",
            body=raw,
            headers={"X-Webhook-Signature": sig_ok},
            event=live_event,
        )
    )
    assert resp_prev.status_code == 401
    assert resp_prev.json()["code"] == "invalid_signature"


def test_execute_refund_rejects_full_mode_on_paid_over_and_allows_overpayment_mode() -> None:
    """mode='full' is rejected on paid_over invoices with 0 API refund calls, while mode='overpayment' succeeds."""
    api_calls: list[dict[str, Any]] = []
    secret = "whsec_paid_over_ref"
    now = 1700000000

    class _RefundMockHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8")) if raw else {}
            api_calls.append({"path": self.path, "body": body})
            payload = json.dumps(
                {
                    "withdrawal_id": f"wdr_{body['mode']}_1",
                    "invoice_id": body["invoice_id"],
                    "mode": body["mode"],
                    "amount": "5.00" if body["mode"] == "overpayment" else "50.00",
                    "currency": "USDT",
                    "network": "TON",
                    "status": "created",
                    "is_test": True,
                }
            ).encode("utf-8")
            self.send_response(201)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    with _MockPaymosServer(_RefundMockHandler) as srv:
        event = _MockEvent(
            slug="overpay2026",
            pk=123,
            currency="USD",
            testmode=True,
            settings={
                "payment_paymos_project_id": "prj_overpay_1",
                "payment_paymos_api_key": "pk_test_overpay",
                "payment_paymos_api_secret": "sk_test_overpay",
                "payment_paymos_webhook_secret": secret,
            },
        )
        order = _MockOrder(code="OVR1", event=event, testmode=True)
        payment = _MockOrderPayment(
            order=order,
            amount=Decimal("50.00"),
            local_id=1,
            state=OrderPaymentStates.PAYMENT_STATE_PENDING,
            info_data={
                "invoice_id": "inv_overpay_ref_1",
                "currency": "USD",
                "status": "awaiting_payment",
                "is_test": True,
            },
        )
        event.paymos_payments = [payment]

        # 1. Confirm payment via real invoice.paid_over webhook so info_data["status"] == "paid_over"
        view = PaymosWebhookView.as_view(now_seconds=now, deduplicator=EventDeduplicator())
        raw_webhook = json.dumps(
            {
                "event_id": "evt_overpay_ref_1",
                "event_type": "invoice.paid_over",
                "version": 1,
                "occurred_at": now,
                "data": {
                    "invoice_id": "inv_overpay_ref_1",
                    "project_id": "prj_overpay_1",
                    "status": "paid_over",
                    "is_test": True,
                    "order": {"amount": "50.00", "currency": "USD"},
                },
            }
        ).encode("utf-8")
        sig = build_webhook_signature_header(secret, now, raw_webhook)
        webhook_resp = view(
            _MockHttpRequest(
                method="POST",
                body=raw_webhook,
                headers={"X-Webhook-Signature": sig},
                event=event,
            )
        )
        assert webhook_resp.status_code == 200
        assert payment.state == OrderPaymentStates.PAYMENT_STATE_CONFIRMED
        assert payment.info_data["status"] == "paid_over"

        provider = PaymosPaymentProvider(event, api_base_url=srv.base_url, allow_loopback_http=True)

        # 2. mode="full" (default and explicit) MUST fail closed with 0 API refund calls
        for idx, extra_info in enumerate(({}, {"mode": "full"}), start=1):
            full_refund = _MockOrderRefund(
                order=order,
                payment=payment,
                amount=Decimal("50.00"),
                local_id=idx,
                info_data=dict(extra_info),
            )
            with pytest.raises(PaymentException, match="overpaid"):
                provider.execute_refund(full_refund)
            assert full_refund.state == OrderRefundStates.REFUND_STATE_CREATED
        assert api_calls == []

        # 3. Case/whitespace variant "  PAID_OVER  " is also rejected with 0 API calls
        padded_payment = _MockOrderPayment(
            order=order,
            amount=Decimal("50.00"),
            local_id=2,
            state=OrderPaymentStates.PAYMENT_STATE_CONFIRMED,
            info_data={"invoice_id": "inv_overpay_ref_2", "status": "  PAID_OVER  ", "is_test": True},
        )
        padded_refund = _MockOrderRefund(order=order, payment=padded_payment, amount=Decimal("50.00"), local_id=3)
        with pytest.raises(PaymentException, match="overpaid"):
            provider.execute_refund(padded_refund)
        assert api_calls == []

        # 4. mode="overpayment" STILL succeeds and calls POST /v1/refunds with mode="overpayment"
        overpay_refund = _MockOrderRefund(
            order=order,
            payment=payment,
            amount=Decimal("5.00"),
            local_id=4,
            info_data={"mode": "overpayment"},
        )
        provider.execute_refund(overpay_refund)
        assert overpay_refund.state == OrderRefundStates.REFUND_STATE_TRANSIT
        assert overpay_refund.info_data["withdrawal_id"] == "wdr_overpayment_1"
        assert overpay_refund.info_data["mode"] == "overpayment"
        assert len(api_calls) == 1
        assert api_calls[0]["path"] == "/v1/refunds"
        assert api_calls[0]["body"]["invoice_id"] == "inv_overpay_ref_1"
        assert api_calls[0]["body"]["mode"] == "overpayment"

