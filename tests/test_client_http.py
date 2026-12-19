"""Live loopback HTTP server tests for PaymosClient (signing, Slowloris, redirects, caps, retries)."""

from __future__ import annotations

import http.server
import json
import socketserver
import threading
import time
from typing import Any

import pytest

from pretix_paymos.client import (
    PaymosApiError,
    PaymosClient,
    PaymosConfigurationError,
    PaymosError,
    PaymosRedirectError,
    PaymosResponseTooLargeError,
    PaymosTimeoutError,
)
from pretix_paymos.signing import sign_request


class _LoopbackServer:
    def __init__(self, handler_cls: type[http.server.BaseHTTPRequestHandler]) -> None:
        self._server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler_cls)
        self._server.daemon_threads = True
        self.port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    def __enter__(self) -> _LoopbackServer:
        self._thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2.0)


def test_loopback_create_invoice_cancel_refund_and_unsigned_time() -> None:
    recorded: list[dict[str, Any]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0"))
            return self.rfile.read(length) if length > 0 else b""

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            recorded.append(
                {
                    "method": "GET",
                    "path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "timestamp": self.headers.get("X-Request-Timestamp"),
                }
            )
            if self.path == "/v1/time":
                self._send_json(200, {"server_time": 1700000123})
                return
            self._send_json(404, {"title": "Not Found", "status": 404, "detail": "Missing", "code": "not_found"})

        def do_POST(self) -> None:
            body = self._read_body()
            recorded.append(
                {
                    "method": "POST",
                    "path": self.path,
                    "authorization": self.headers.get("Authorization"),
                    "timestamp": self.headers.get("X-Request-Timestamp"),
                    "body": json.loads(body.decode("utf-8")) if body else None,
                    "raw_body": body,
                }
            )
            if self.path == "/v1/invoices":
                req = json.loads(body.decode("utf-8"))
                self._send_json(
                    201,
                    {
                        "invoice_id": "inv_74BPZFhr9qy9Uz2fbRkdJX",
                        "project_id": req["project_id"],
                        "status": "awaiting_client",
                        "is_test": True,
                        "payment_url": "https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX",
                    },
                )
                return
            if self.path == "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel":
                self._send_json(
                    200,
                    {
                        "invoice_id": "inv_74BPZFhr9qy9Uz2fbRkdJX",
                        "status": "cancelled",
                    },
                )
                return
            if self.path == "/v1/refunds":
                req = json.loads(body.decode("utf-8"))
                self._send_json(
                    201,
                    {
                        "withdrawal_id": "wdr_refund_1",
                        "invoice_id": req["invoice_id"],
                        "mode": req["mode"],
                        "amount": "49.00",
                        "currency": "USDT",
                        "network": "TRC20",
                        "status": "created",
                        "first_sender": "TTestSenderAddress",
                        "created_at": 1700000123,
                        "type": "refund",
                        "project_id": "prj_1",
                    },
                )
                return
            self._send_json(404, {"title": "Not Found", "status": 404, "detail": "Missing", "code": "not_found"})

    with _LoopbackServer(Handler) as srv:
        # 1. Unsigned GET /v1/time without credentials.
        server_time = PaymosClient.fetch_server_time(
            base_url=srv.base_url,
            allow_loopback_http=True,
        )
        assert server_time == 1700000123
        assert recorded[-1]["authorization"] is None
        assert recorded[-1]["timestamp"] is None

        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            project_id="prj_1",
            base_url=srv.base_url,
            allow_loopback_http=True,
            clock=lambda: 1700000000.0,
        )
        # Signed client's get_time() ALSO sends zero auth headers.
        assert client.get_time() == {"server_time": 1700000123}
        assert recorded[-1]["authorization"] is None
        assert recorded[-1]["timestamp"] is None

        # 2. POST /v1/invoices with strict 8-field allowlist + verified wire signature.
        inv = client.create_invoice(
            amount="49.00",
            currency="USD",
            external_order_id="conf-ORD1-P-1",
            customer_fee_percent=50,
            client_id="attendee@example.com",
            products=[{"title": "Conference Pass", "quantity": 1, "unit_amount": "49.00"}],
        )
        assert inv["invoice_id"] == "inv_74BPZFhr9qy9Uz2fbRkdJX"
        create_req = recorded[-1]
        assert set(create_req["body"].keys()) == {
            "project_id",
            "amount",
            "currency",
            "external_order_id",
            "customer_fee_percent",
            "client_id",
            "products",
        }
        expected_sig = sign_request(
            "pk_test_key",
            "sk_test_secret",
            1700000000,
            "POST",
            "/v1/invoices",
            "",
            create_req["raw_body"],
        )
        assert create_req["authorization"] == expected_sig.authorization
        assert create_req["timestamp"] == "1700000000"

        # 3. POST /v1/invoices/{id}/cancel sends required {"reason": "..."}.
        canceled = client.cancel_invoice("inv_74BPZFhr9qy9Uz2fbRkdJX", reason="Attendee switched payment method")
        assert canceled["status"] == "cancelled"
        assert recorded[-1]["body"] == {"reason": "Attendee switched payment method"}

        # 4. POST /v1/refunds requires inv_* invoice_id.
        refund = client.create_refund(
            invoice_id="inv_74BPZFhr9qy9Uz2fbRkdJX",
            mode="full",
            external_order_id="refund-ORD1-R-1",
        )
        assert refund["withdrawal_id"] == "wdr_refund_1"
        assert recorded[-1]["body"] == {
            "invoice_id": "inv_74BPZFhr9qy9Uz2fbRkdJX",
            "mode": "full",
            "external_order_id": "refund-ORD1-R-1",
        }

        with pytest.raises(PaymosConfigurationError):
            client.create_refund(invoice_id="not_an_inv", mode="full", external_order_id="ref-2")


def test_loopback_refuses_http_redirects_without_following() -> None:
    target_hits = 0

    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_GET(self) -> None:
            nonlocal target_hits
            if self.path == "/redirect-target":
                target_hits += 1
                self.send_response(200)
                self.end_headers()
                return
            self.send_response(302)
            self.send_header("Location", "/redirect-target")
            self.send_header("Content-Length", "0")
            self.end_headers()

    with _LoopbackServer(RedirectHandler) as srv:
        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=0,
        )
        with pytest.raises(PaymosRedirectError) as exc_info:
            client.get_invoice("inv_redirect_1")
        assert exc_info.value.status == 302
        assert target_hits == 0


def test_loopback_slowloris_streaming_body_aborts_on_monotonic_deadline() -> None:
    stop_trickle = threading.Event()

    class SlowlorisHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "200")
            self.end_headers()
            try:
                self.wfile.write(b'{"invoice_id":"')
                self.wfile.flush()
                # Trickle 1 byte every 40ms for up to 3 seconds: per-read socket timeout
                # would stay alive forever, while monotonic wall-clock deadline MUST abort.
                for _ in range(75):
                    if stop_trickle.is_set():
                        break
                    time.sleep(0.04)
                    self.wfile.write(b"a")
                    self.wfile.flush()
            except OSError:
                pass

    with _LoopbackServer(SlowlorisHandler) as srv:
        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            base_url=srv.base_url,
            allow_loopback_http=True,
            timeout_seconds=0.25,
            max_retries=0,
        )
        started = time.monotonic()
        try:
            with pytest.raises(PaymosTimeoutError):
                client.get_invoice("inv_slow_1")
        finally:
            stop_trickle.set()
        elapsed = time.monotonic() - started
        assert elapsed < 1.0


def test_loopback_slowloris_header_stall_aborts_on_monotonic_deadline() -> None:
    stop_stall = threading.Event()

    class HeaderStallHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_GET(self) -> None:
            # Accept connection and stall before sending HTTP response headers.
            stop_stall.wait(timeout=3.0)

    with _LoopbackServer(HeaderStallHandler) as srv:
        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            base_url=srv.base_url,
            allow_loopback_http=True,
            timeout_seconds=0.25,
            max_retries=0,
        )
        started = time.monotonic()
        try:
            with pytest.raises(PaymosTimeoutError):
                client.get_invoice("inv_hdr_stall")
        finally:
            stop_stall.set()
        elapsed = time.monotonic() - started
        assert elapsed < 1.0


def test_loopback_slowloris_connection_close_updates_resp_socket_timeout() -> None:
    stop_trickle = threading.Event()

    class CloseSlowlorisHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("Connection", "close")
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "200")
            self.end_headers()
            try:
                self.wfile.write(b'{"invoice_id":"')
                self.wfile.flush()
                for _ in range(75):
                    if stop_trickle.is_set():
                        break
                    time.sleep(0.04)
                    self.wfile.write(b"z")
                    self.wfile.flush()
            except OSError:
                pass

    with _LoopbackServer(CloseSlowlorisHandler) as srv:
        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            base_url=srv.base_url,
            allow_loopback_http=True,
            timeout_seconds=0.25,
            max_retries=0,
        )
        started = time.monotonic()
        try:
            with pytest.raises(PaymosTimeoutError):
                client.get_invoice("inv_close_slow_1")
        finally:
            stop_trickle.set()
        assert (time.monotonic() - started) < 1.0


def test_h4_overall_retry_deadline_never_overshoots_on_large_retry_after() -> None:
    calls = 0
    sleeps: list[float] = []

    class RetryAfter30Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_POST(self) -> None:
            nonlocal calls
            calls += 1
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            self.send_response(429)
            self.send_header("Retry-After", "30")
            self.send_header("Content-Length", "0")
            self.end_headers()

    with _LoopbackServer(RetryAfter30Handler) as srv:
        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            project_id="prj_1",
            base_url=srv.base_url,
            allow_loopback_http=True,
            timeout_seconds=0.5,
            max_retries=2,
            sleep=sleeps.append,
        )
        with pytest.raises(PaymosApiError) as exc_info:
            client.create_invoice(amount="10.00", currency="USD", external_order_id="ord-ra30")
        assert exc_info.value.status == 429
        # Delay 30s >= remaining 0.5s: MUST NOT sleep or overshoot overall timeout.
        assert calls == 1
        assert sleeps == []


def test_c5_rejects_reserved_wgt_external_order_id_and_l2_rejects_nan_json() -> None:
    class NanHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_GET(self) -> None:
            body = b'{"invoice_id":"inv_nan","amount":NaN}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    with _LoopbackServer(NanHandler) as srv:
        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            project_id="prj_1",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=0,
        )
        with pytest.raises(PaymosConfigurationError, match="wgt_"):
            client.create_invoice(amount="10.00", currency="USD", external_order_id="wgt_reserved_1")
        with pytest.raises(PaymosConfigurationError, match="wgt_"):
            client.create_invoice(amount="10.00", currency="USD", external_order_id="WGT_reserved_2")

        with pytest.raises(PaymosError, match="invalid JSON"):
            client.get_invoice("inv_nan")


def test_loopback_oversized_response_rejected() -> None:
    class BigHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_GET(self) -> None:
            payload = b'{"data":"' + (b"x" * 2048) + b'"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            try:
                self.wfile.write(payload)
            except OSError:
                pass

    with _LoopbackServer(BigHandler) as srv:
        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_response_bytes=256,
            max_retries=0,
        )
        with pytest.raises(PaymosResponseTooLargeError):
            client.get_invoice("inv_big_1")


def test_loopback_untrusted_checkout_url_and_api_error_redaction() -> None:
    class EvilAndErrorHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            body = json.loads(raw.decode("utf-8"))
            if body.get("external_order_id") == "evil-url":
                resp = json.dumps(
                    {
                        "invoice_id": "inv_evil_1",
                        "status": "awaiting_client",
                        "payment_url": "https://evil.example/phish/inv_evil_1",
                    }
                ).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return

            err_body = json.dumps(
                {
                    "type": "about:blank",
                    "title": "Bad Request",
                    "status": 400,
                    "detail": "Validation failed for sk_test_secret.",
                    "code": "validation_failed",
                    "errors": [
                        {"code": "field_required", "field": "amount", "message": "Invalid amount."}
                    ],
                }
            ).encode("utf-8")
            self.send_response(400)
            self.send_header("Content-Type", "application/problem+json; charset=utf-8")
            self.send_header("Content-Length", str(len(err_body)))
            self.end_headers()
            self.wfile.write(err_body)

    with _LoopbackServer(EvilAndErrorHandler) as srv:
        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            project_id="prj_1",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=0,
        )
        with pytest.raises(PaymosError, match="Hosted Checkout allowlist"):
            client.create_invoice(amount="10.00", currency="USD", external_order_id="evil-url")

        with pytest.raises(PaymosApiError) as exc_info:
            client.create_invoice(amount="10.00", currency="USD", external_order_id="trigger-400")
        err = exc_info.value
        assert err.status == 400
        assert err.code == "validation_failed"
        assert err.field is None
        assert "sk_test_secret" not in str(err)
        assert "[REDACTED]" in str(err)
        assert len(err.errors) == 1
        first_err = next(iter(err.errors))
        assert first_err.field == "amount"


def test_retry_policy_matches_contract() -> None:
    calls: list[tuple[str, str]] = []
    sleeps: list[float] = []

    class RetryHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            del format, args

        def do_GET(self) -> None:
            calls.append(("GET", self.path))
            if len([c for c in calls if c[0] == "GET"]) == 1:
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            resp = b'{"invoice_id":"inv_retry_ok","status":"paid"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(resp)))
            self.end_headers()
            self.wfile.write(resp)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            calls.append(("POST", self.path))
            post_n = len([c for c in calls if c[0] == "POST"])
            if self.path == "/v1/invoices" and post_n == 1:
                self.send_response(429)
                self.send_header("Retry-After", "1")
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if self.path == "/v1/invoices" and post_n == 2:
                resp = json.dumps(
                    {
                        "invoice_id": "inv_429_ok",
                        "status": "awaiting_client",
                        "payment_url": "https://pay.paymos.io/i/inv_429_ok",
                    }
                ).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)
                return
            # 503 on POST MUST NOT retry.
            self.send_response(503)
            self.send_header("Content-Length", "0")
            self.end_headers()

    with _LoopbackServer(RetryHandler) as srv:
        client = PaymosClient(
            api_key="pk_test_key",
            api_secret="sk_test_secret",
            project_id="prj_1",
            base_url=srv.base_url,
            allow_loopback_http=True,
            max_retries=2,
            sleep=sleeps.append,
        )
        # GET retries 503.
        assert client.get_invoice("inv_retry_ok")["status"] == "paid"
        assert len([c for c in calls if c[0] == "GET"]) == 2

        # POST retries 429 honoring Retry-After.
        inv = client.create_invoice(amount="15.00", currency="USD", external_order_id="retry-429")
        assert inv["invoice_id"] == "inv_429_ok"
        assert 1.0 in sleeps

        # POST does NOT retry 503.
        before = len([c for c in calls if c[0] == "POST"])
        with pytest.raises(PaymosApiError) as exc_info:
            client.cancel_invoice("inv_429_ok", reason="test")
        assert exc_info.value.status == 503
        assert len([c for c in calls if c[0] == "POST"]) == before + 1
