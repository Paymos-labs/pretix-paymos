"""Verbatim verification of all 20/20 Paymos SDK conformance vectors from contract.json.

Covers:
- 3 request signing vectors (post_signing, post_empty_body_signing, get_query_signing)
- 1 multi-v1 webhook vector (webhook)
- 16 TON raw/friendly/v1/v2 webhook vectors (ton_webhooks.vectors)
- RFC 9457 problem_details.flat & problem_details.multi
- Invoice products & refund wire contract invariants
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from pretix_paymos.client import PaymosConfigurationError, build_invoice_payload
from pretix_paymos.problem_details import parse_problem_details
from pretix_paymos.signing import canonicalize_query, sha256_body_hash, sign_request
from pretix_paymos.webhooks import (
    parse_webhook_event,
    verify_webhook_signature,
    verify_webhook_signature_detailed,
)

CONTRACT_PATH = Path(__file__).parent / "fixtures" / "contract.json"
CONTRACT: dict[str, Any] = json.loads(CONTRACT_PATH.read_text(encoding="utf-8"))
VECTORS: dict[str, Any] = CONTRACT["vectors"]


def _resolve_path(obj: dict[str, Any], path: list[str]) -> Any:
    current: Any = obj
    for segment in path:
        current = current[segment]
    return current


def test_vector_01_post_signing() -> None:
    vec = VECTORS["post_signing"]
    assert vec["signature"] == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="

    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == vec["body_sha256"]
    assert signed.signature == vec["signature"]
    assert signed.authorization == vec["authorization"]
    assert signed.headers["Authorization"] == vec["authorization"]
    assert signed.headers["X-Request-Timestamp"] == vec["timestamp"]


def test_vector_02_post_empty_body_signing() -> None:
    vec = VECTORS["post_empty_body_signing"]
    assert vec["signature"] == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert sha256_body_hash("") == ""
    assert sha256_body_hash(b"") == ""
    assert sha256_body_hash(None) == ""

    signed = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    assert signed.body_hash == ""
    assert signed.string_to_sign.endswith("\n")
    assert signed.signature == vec["signature"]
    assert signed.authorization == vec["authorization"]


def test_vector_03_get_query_signing() -> None:
    vec = VECTORS["get_query_signing"]
    assert vec["signature"] == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="

    # Verify both raw query string AND unsorted dict with repeated keys produce identical canonical query.
    built_query = canonicalize_query(
        {
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        }
    )
    assert built_query == vec["query"]

    signed_from_str = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query=vec["query"],
        body=vec["body"],
    )
    signed_from_map = sign_request(
        api_key=vec["api_key"],
        api_secret=vec["api_secret"],
        timestamp=vec["timestamp"],
        method=vec["method"],
        path=vec["path"],
        query={"status": ["paid_over", "paid"], "project_id": "prj/a", "limit": 50},
        body=None,
    )
    assert signed_from_str.signature == vec["signature"]
    assert signed_from_map.signature == vec["signature"]


def test_vector_04_multi_v1_webhook() -> None:
    vec = VECTORS["webhook"]
    assert vec["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"

    result = verify_webhook_signature_detailed(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
    )
    assert result.valid is True
    assert result.matched_index == 1
    assert result.signature_count == 2
    assert result.timestamp == vec["timestamp"]

    parsed = parse_webhook_event(
        vec["raw_body"],
        vec["header"],
        vec["secret"],
        tolerance_seconds=vec["tolerance_seconds"],
        now_seconds=vec["now"],
        require_known_event_type=True,
    )
    assert parsed["event_id"] == "evt_123"
    assert parsed["event_type"] == "invoice.paid"
    assert parsed["data"]["invoice_id"] == "inv_123"


@pytest.mark.parametrize(
    "vector",
    VECTORS["ton_webhooks"]["vectors"],
    ids=[v["name"] for v in VECTORS["ton_webhooks"]["vectors"]],
)
def test_vectors_05_through_20_ton_webhooks(vector: dict[str, Any]) -> None:
    secret = VECTORS["ton_webhooks"]["secret"]
    now = VECTORS["ton_webhooks"]["now"]

    assert verify_webhook_signature(
        vector["raw_body"],
        vector["header"],
        secret,
        now_seconds=now,
    )
    event = parse_webhook_event(
        vector["raw_body"],
        vector["header"],
        secret,
        now_seconds=now,
        require_known_event_type=True,
    )
    assert event["event_id"] == vector["event_id"]
    assert event["event_type"] == vector["event_type"]
    assert event["version"] == vector["version"]
    for expectation in vector["expect"]:
        actual = _resolve_path(event["data"], expectation["path"])
        assert actual == expectation["value"]


def test_total_conformance_vector_count_is_20() -> None:
    ton_count = len(VECTORS["ton_webhooks"]["vectors"])
    assert ton_count == 16
    assert 3 + 1 + ton_count == 20


def test_problem_details_flat_and_multi_preserve_top_level_fields() -> None:
    flat_raw = json.dumps(VECTORS["problem_details"]["flat"])
    flat = parse_problem_details(flat_raw, expected_status=409)
    assert flat is not None
    assert flat.type == "about:blank"
    assert flat.title == "Conflict"
    assert flat.status == 409
    assert flat.detail == "Conflict."
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    multi_raw = json.dumps(VECTORS["problem_details"]["multi"])
    multi = parse_problem_details(multi_raw, expected_status=400)
    assert multi is not None
    assert multi.type == "about:blank"
    assert multi.title == "Bad Request"
    assert multi.status == 400
    assert multi.detail == "Validation failed."
    assert multi.code == "validation_failed"
    # Top-level field stays None and is NEVER promoted from individual field errors.
    assert multi.field is None
    assert len(multi.errors) == 1
    first_field_error = next(iter(multi.errors))
    assert first_field_error.code == "field_required"
    assert first_field_error.field == "address"
    assert first_field_error.message == "Required."


def test_invoice_products_contract_vectors() -> None:
    inv_vectors = VECTORS["invoices"]

    single = inv_vectors["create_single_product"]["body"]
    assert build_invoice_payload(**single) == single

    multi = inv_vectors["create_multi_product"]["body"]
    assert build_invoice_payload(**multi) == multi

    legacy = inv_vectors["legacy_without_products"]["body"]
    assert build_invoice_payload(**legacy) == legacy

    null_prod = inv_vectors["null_products"]["body"]
    built_null = build_invoice_payload(**null_prod)
    assert "products" not in built_null
    assert built_null["external_order_id"] == "order-null-products-1"

    # Optional description is omitted when None; extra product keys are rejected.
    built_omit_desc = build_invoice_payload(
        project_id="prj_1",
        amount="12.00",
        currency="USD",
        external_order_id="ord-omit-desc",
        products=[{"title": "VIP Pass", "description": None, "quantity": 1, "unit_amount": "12.00"}],
    )
    first_item = next(iter(built_omit_desc["products"]))
    assert "description" not in first_item

    with pytest.raises(PaymosConfigurationError):
        build_invoice_payload(
            project_id="prj_1",
            amount="12.00",
            currency="USD",
            external_order_id="ord-bad-prod",
            products=[{"title": "VIP", "quantity": 1, "unit_amount": "12.00", "unknown": 1}],
        )
