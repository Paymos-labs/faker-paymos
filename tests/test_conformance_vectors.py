"""Pin and verify all 20/20 conformance vectors from tests/fixtures/contract.json."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from faker_paymos import (
    API_BASE_URL,
    parse_problem_details,
    parse_webhook_event,
    sha256_body_hash,
    sign_request,
    verify_webhook_signature_detailed,
)

CONTRACT_PATH = Path(__file__).parent / "fixtures" / "contract.json"
EXPECTED_CONTRACT_SHA256 = "d1f162106fe7583f1843b197f37bc652bc36513d619b1eafef6dc38f5a7bf975"


def _load_contract() -> dict[str, Any]:
    raw = CONTRACT_PATH.read_bytes().replace(b"\r\n", b"\n")
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_CONTRACT_SHA256
    return json.loads(raw.decode("utf-8"))


def _get_nested(obj: dict[str, Any], path: list[str]) -> Any:
    cur: Any = obj
    for key in path:
        cur = cur[key]
    return cur


def test_contract_signing_vectors() -> None:
    contract = _load_contract()
    assert contract["base_url"] == API_BASE_URL
    vectors = contract["vectors"]

    # 1. POST with JSON body
    post_v = vectors["post_signing"]
    assert sha256_body_hash(post_v["body"]) == post_v["body_sha256"]
    signed_post = sign_request(
        post_v["api_key"],
        post_v["api_secret"],
        post_v["timestamp"],
        post_v["method"],
        post_v["path"],
        query=post_v["query"],
        body=post_v["body"],
    )
    assert signed_post.signature == "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak="
    assert signed_post.signature == post_v["signature"]
    assert signed_post.authorization == post_v["authorization"]
    assert signed_post.headers["X-Request-Timestamp"] == post_v["timestamp"]
    assert signed_post.headers["Authorization"].startswith("HMAC-SHA256 ")

    # 2. POST with empty body (body_hash MUST be "", never sha256(""))
    empty_v = vectors["post_empty_body_signing"]
    assert sha256_body_hash(empty_v["body"]) == ""
    signed_empty = sign_request(
        empty_v["api_key"],
        empty_v["api_secret"],
        empty_v["timestamp"],
        empty_v["method"],
        empty_v["path"],
        query=empty_v["query"],
        body=empty_v["body"],
    )
    assert signed_empty.body_hash == ""
    assert signed_empty.signature == "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8="
    assert signed_empty.signature == empty_v["signature"]
    assert signed_empty.authorization == empty_v["authorization"]

    # 3. GET with RFC 3986 sorted query and repeated keys
    get_v = vectors["get_query_signing"]
    signed_get = sign_request(
        get_v["api_key"],
        get_v["api_secret"],
        get_v["timestamp"],
        get_v["method"],
        get_v["path"],
        query={
            "status": ["paid_over", "paid"],
            "project_id": "prj/a",
            "limit": 50,
        },
        body="",
    )
    assert signed_get.signature == "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0="
    assert signed_get.signature == get_v["signature"]

    # Direct query string input must produce identical signature
    signed_get_raw = sign_request(
        get_v["api_key"],
        get_v["api_secret"],
        get_v["timestamp"],
        get_v["method"],
        get_v["path"],
        query=get_v["query"],
        body="",
    )
    assert signed_get_raw.signature == get_v["signature"]


def test_contract_webhook_vector_and_all_16_ton_vectors() -> None:
    contract = _load_contract()
    vectors = contract["vectors"]

    # 4. Canonical multi-v1 webhook vector
    wh = vectors["webhook"]
    assert wh["signature"] == "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    event, res = parse_webhook_event(
        wh["raw_body"],
        wh["header"],
        wh["secret"],
        tolerance_seconds=wh["tolerance_seconds"],
        now_seconds=wh["now"],
    )
    assert res.valid is True
    assert res.matched_index == 1
    assert res.matched_secret_slot == "primary"
    assert event.event_id == "evt_123"
    assert event.event_type == "invoice.paid"
    assert event.data["invoice_id"] == "inv_123"

    # 5..20. All 16 TON webhook vectors (raw, friendly, v1, v2)
    ton = vectors["ton_webhooks"]
    ton_vectors = ton["vectors"]
    assert len(ton_vectors) == 16
    for vec in ton_vectors:
        ev, vr = parse_webhook_event(
            vec["raw_body"],
            vec["header"],
            ton["secret"],
            now_seconds=ton["now"],
            tolerance_seconds=300,
        )
        assert vr.valid is True, f"TON vector {vec['name']} failed verification"
        assert ev.event_id == vec["event_id"]
        assert ev.event_type == vec["event_type"]
        assert ev.version == vec["version"]
        for check in vec["expect"]:
            assert _get_nested(ev.data, check["path"]) == check["value"]

        # Exact-second tolerance=0 must also pass when now == t
        vr_zero = verify_webhook_signature_detailed(
            vec["raw_body"],
            vec["header"],
            ton["secret"],
            now_seconds=ton["now"],
            tolerance_seconds=0,
        )
        assert vr_zero.valid is True


def test_contract_problem_details_and_resource_vectors() -> None:
    contract = _load_contract()
    vectors = contract["vectors"]

    # 17. ProblemDetails flat vector
    flat_raw = json.dumps(vectors["problem_details"]["flat"])
    flat = parse_problem_details(flat_raw, expected_status=409)
    assert flat is not None
    assert flat.type == "about:blank"
    assert flat.status == 409
    assert flat.code == "conflict"
    assert flat.field == "client_request_id"
    assert flat.errors == ()

    # 18. ProblemDetails multi-error vector
    multi_raw = json.dumps(vectors["problem_details"]["multi"])
    multi = parse_problem_details(multi_raw, expected_status=400)
    assert multi is not None
    assert multi.status == 400
    assert multi.code == "validation_failed"
    assert multi.field is None
    assert len(multi.errors) == 1
    (first_field_err,) = multi.errors
    assert first_field_err.code == "field_required"
    assert first_field_err.field == "address"
    assert first_field_err.message == "Required."

    # 19. Refunds contract vector invariants
    refunds = vectors["refunds"]
    assert refunds["create"]["path"] == "/v1/refunds"
    assert refunds["wire"]["modes"] == ["full", "overpayment"]
    assert refunds["simulate"]["path"] == "/v1/sandbox/refunds/{id}/simulate"

    # 20. Invoices products contract invariants
    invoices = vectors["invoices"]
    assert invoices["create_single_product"]["response"]["payment_url"] == "https://pay.paymos.io/i/inv_prod_1"
    assert invoices["null_products"]["body"]["products"] is None
    assert invoices["products_wire"]["excluded_from_webhooks"] is True
