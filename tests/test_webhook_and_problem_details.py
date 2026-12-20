"""RFC 9457 ProblemDetails, constant-time webhook verification, strict JSON, and HTTP framing tests."""

from __future__ import annotations

import json

import pytest

from faker_paymos.problem_details import (
    FieldError,
    build_problem_details,
    is_safe_problem_code,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response_headers,
    validate_problem_type_uri,
)
from faker_paymos.webhook import (
    FORBIDDEN_SIGNATURE_ALIASES,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookUnsupportedMediaTypeError,
    WebhookVerificationError,
    build_webhook_signature_header,
    decode_and_validate_payload,
    has_comma_joined_duplicate_signature,
    is_method_override_query_param,
    strict_json_loads,
    validate_http_webhook_request,
    verify_http_webhook_request,
    verify_webhook_signature_detailed,
    webhook_error_to_problem,
)

PRIMARY_SECRET = "whsec_primary_valid_secret"
PREVIOUS_SECRET = "whsec_previous_valid_secret"
VALID_EVENT_BODY = (
    '{"event_id":"evt_frame_1","event_type":"invoice.paid","version":1,'
    '"occurred_at":1700000000,"data":{"invoice_id":"inv_1","note":null,"is_test":true}}'
)


def test_problem_details_codes_type_uris_and_header_collisions() -> None:
    assert is_safe_problem_code("invalid_signature") is True
    assert is_safe_problem_code("pk_test_123") is False
    assert is_safe_problem_code("sk_test_123") is False
    assert is_safe_problem_code("whsec_abc") is False
    assert is_safe_problem_code("my_secret_tok", ("my_secret_tok",)) is False

    # Valid type URIs
    assert validate_problem_type_uri("about:blank") is True
    assert validate_problem_type_uri("https://paymos.io/docs/errors/codes#invalid_signature") is True
    assert validate_problem_type_uri("https://[::1]:443/errors/conflict") is True

    # Invalid type URIs: @, :, :0, :00443, >65535, [/] outside IPv6, multiple #, %00..%1f/%7f
    for bad_uri in (
        "http://example.com/docs/errors/codes",
        "javascript:alert(1)",
        "https://user@example.com/docs/errors/codes",
        "https://example.com:/docs/errors/codes",
        "https://[::1]:/docs/errors/codes",
        "https://example.com:0/docs/errors/codes",
        "https://example.com:00443/docs/errors/codes",
        "https://example.com:65536/docs/errors/codes",
        "https://example.com/docs/[bad]",
        "https://example.com/docs/a]b",
        "https://example.com/docs#frag1#frag2",
        "https://example.com/docs/%00bad",
        "https://example.com/docs/%1fbad",
        "https://example.com/docs/%7fbad",
        "https://example.com/docs/%2500bad",
        "https://example.com/docs/pk_test_secret",
    ):
        assert validate_problem_type_uri(bad_uri) is False, f"Must reject {bad_uri!r}"

    # Case-insensitive header collision prevention + locked security headers
    hdrs = problem_response_headers(
        {
            "content-type": "text/html",
            "X-Content-Type-Options": "unsafe",
            "Cache-Control": "public",
            "Allow": "POST",
            "allow": "GET",
            "X-Custom-Trace": "tr_123",
            "x-custom-trace": "tr_override",
            "Authorization": "HMAC-SHA256 pk_test_k:sig",
            "Set-Cookie": "session=1",
        }
    )
    assert hdrs["Content-Type"] == "application/problem+json; charset=utf-8"
    assert hdrs["X-Content-Type-Options"] == "nosniff"
    assert hdrs["Cache-Control"] == "no-store"
    assert hdrs["Allow"] == "POST"
    assert "allow" not in hdrs
    assert hdrs["X-Custom-Trace"] == "tr_123"
    assert "x-custom-trace" not in hdrs
    assert "Authorization" not in hdrs
    assert "Set-Cookie" not in hdrs

    # Non-finite float rejection (9e308) in parse_problem_details
    assert parse_problem_details('{"status":400,"detail":"x","extra":9e308}') is None
    fb = parse_problem_details_or_fallback(400, '{"status":400,"detail":"sk_test_leak","n":9e308}')
    assert "sk_test_leak" not in fb.detail
    assert fb.status == 400

    # FieldError rejects secret code; build_problem_details redacts detail
    with pytest.raises(ValueError):
        FieldError(code="sk_test_leak", message="bad")
    prob = build_problem_details(
        400,
        "validation_failed",
        "Bad input sk_test_secret99",
        errors=(FieldError(code="invalid_field", field="amount", message="Required."),),
    )
    assert "sk_test_secret99" not in prob.detail
    (only_err,) = prob.errors
    assert only_err.code == "invalid_field"


def test_webhook_method_override_benign_queries_not_405_and_strict_framing() -> None:
    sig = build_webhook_signature_header(PRIMARY_SECRET, 1700000000, VALID_EVENT_BODY)
    valid_headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-Webhook-Signature": sig,
    }

    # Benign query strings MUST NOT trigger HTTP 405!
    for benign_qs in (
        "rate%25=1",
        "café%201=1",
        "caf%C3%A9%25201=1",
        "?rate%25=1&caf%C3%A9%25201=1",
        "/webhook?café%201=1",
    ):
        assert is_method_override_query_param(benign_qs) is False, f"False 405 on {benign_qs!r}"
        ev, vr = verify_http_webhook_request(
            method="POST",
            headers=valid_headers,
            raw_body=VALID_EVENT_BODY,
            secret=PRIMARY_SECRET,
            query_string=benign_qs,
            now_seconds=1700000000,
        )
        assert vr.valid is True
        assert ev.data["note"] is None

    # Actual _method overrides MUST trigger 405
    for evil_qs in (
        "_method=DELETE",
        "%5fmethod=PUT",
        "%255Fmethod=PATCH",
        "a=1;_method=GET",
        "_method=DELETE&next=https://paymos.io?x=1",
    ):
        assert is_method_override_query_param(evil_qs) is True
        with pytest.raises(WebhookMethodNotAllowedError):
            validate_http_webhook_request(
                method="POST",
                headers=valid_headers,
                raw_body=VALID_EVENT_BODY,
                query_string=evil_qs,
            )

    # Strict case-sensitive "POST"
    for bad_method in ("post", "Post", "GET", "PUT"):
        with pytest.raises(WebhookMethodNotAllowedError):
            validate_http_webhook_request(
                method=bad_method,
                headers=valid_headers,
                raw_body=VALID_EVENT_BODY,
            )

    # raw_body str length cap enforced BEFORE .encode("utf-8") (413 even on str with lone surrogate past cap)
    huge_str = "a" * (1_048_576 + 1) + "\ud800"
    with pytest.raises(WebhookPayloadTooLargeError):
        validate_http_webhook_request(
            method="POST",
            headers={**valid_headers, "Content-Encoding": "gzip"},
            raw_body=huge_str,
        )
    res_huge = verify_webhook_signature_detailed(
        huge_str,
        sig,
        PRIMARY_SECRET,
        now_seconds=1700000000,
    )
    assert res_huge.valid is False
    assert res_huge.reason == "payload_too_large"

    # Precedence: 415 Content-Encoding, 400 CL+TE / forbidden aliases / dup sig, 415 Content-Type, 401 missing sig
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        validate_http_webhook_request(
            method="POST",
            headers={**valid_headers, "Content-Encoding": "gzip"},
            raw_body=VALID_EVENT_BODY,
        )
    with pytest.raises(WebhookHeaderError):
        validate_http_webhook_request(
            method="POST",
            headers={
                **valid_headers,
                "Content-Length": str(len(VALID_EVENT_BODY)),
                "Transfer-Encoding": "chunked",
            },
            raw_body=VALID_EVENT_BODY,
        )
    for alias in FORBIDDEN_SIGNATURE_ALIASES[:6]:
        with pytest.raises(WebhookHeaderError):
            validate_http_webhook_request(
                method="POST",
                headers=[("Content-Type", "application/json"), ("X-Webhook-Signature", sig), (alias, sig)],
                raw_body=VALID_EVENT_BODY,
            )
    assert has_comma_joined_duplicate_signature(f"{sig}, {sig}") is True
    with pytest.raises(WebhookHeaderError):
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json", "X-Webhook-Signature": f"{sig}, {sig}"},
            raw_body=VALID_EVENT_BODY,
        )
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Type": "text/plain", "X-Webhook-Signature": sig},
            raw_body=VALID_EVENT_BODY,
        )
    with pytest.raises(WebhookVerificationError) as exc_401:
        validate_http_webhook_request(
            method="POST",
            headers={"Content-Type": "application/json"},
            raw_body=VALID_EVENT_BODY,
        )
    assert webhook_error_to_problem(exc_401.value).status == 401


def test_webhook_primary_required_tolerance_0_to_86400_and_strict_json() -> None:
    sig_prev = build_webhook_signature_header(PREVIOUS_SECRET, 1700000000, VALID_EVENT_BODY)
    sig_pri = build_webhook_signature_header(PRIMARY_SECRET, 1700000000, VALID_EVENT_BODY)

    # Primary-required fail-closed 401 even when previous_secret is valid!
    for bad_primary in (None, "", "not_a_whsec", "whsec_", "pk_test_wrong"):
        res_fc = verify_webhook_signature_detailed(
            VALID_EVENT_BODY,
            sig_prev,
            bad_primary,
            previous_secret=PREVIOUS_SECRET,
            now_seconds=1700000000,
        )
        assert res_fc.valid is False
        assert res_fc.reason == "invalid_signature"

    # Tolerance 0..86400s allowing 0
    assert (
        verify_webhook_signature_detailed(
            VALID_EVENT_BODY,
            sig_pri,
            PRIMARY_SECRET,
            tolerance_seconds=0,
            now_seconds=1700000000,
        ).valid
        is True
    )
    assert (
        verify_webhook_signature_detailed(
            VALID_EVENT_BODY,
            sig_pri,
            PRIMARY_SECRET,
            tolerance_seconds=0,
            now_seconds=1700000001,
        ).valid
        is False
    )
    assert (
        verify_webhook_signature_detailed(
            VALID_EVENT_BODY,
            sig_pri,
            PRIMARY_SECRET,
            tolerance_seconds=86400,
            now_seconds=1700086400,
        ).valid
        is True
    )
    for bad_tol in (-1, 86401, True, False):
        res_tol = verify_webhook_signature_detailed(
            VALID_EVENT_BODY,
            sig_pri,
            PRIMARY_SECRET,
            tolerance_seconds=bad_tol,  # type: ignore[arg-type]
            now_seconds=1700000000,
        )
        assert res_tol.valid is False
        assert res_tol.reason == "invalid_tolerance"

    # strict_json_loads(reject_floats=...) + non-finite float 9e308 + BOM + duplicate keys + depth > 32
    assert strict_json_loads('{"x": 1.25}') == {"x": 1.25}
    with pytest.raises(WebhookPayloadError):
        strict_json_loads('{"x": 1.25}', reject_floats=True)
    with pytest.raises(WebhookPayloadError):
        strict_json_loads('{"x": 9e308}')
    with pytest.raises(WebhookPayloadError):
        strict_json_loads('{"a": 1, "\\u0061": 2}')
    with pytest.raises(WebhookPayloadError):
        strict_json_loads("\ufeff{}")
    with pytest.raises(WebhookPayloadError):
        strict_json_loads("[" * 33 + "1" + "]" * 33)

    # Unicode \p{Cf} format chars rejected in event_id
    bad_payload = json.dumps(
        {
            "event_id": "evt_\u200b1",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": 1700000000,
            "data": {},
        }
    )
    with pytest.raises(WebhookPayloadError):
        decode_and_validate_payload(bad_payload)


def test_problem_details_sensitive_headers_strict_text_types_and_field_error_repr() -> None:
    """HIGH-1 & MEDIUM-2 regressions: expanded sensitive header redaction, TypeError on non-str fields, repr."""
    from faker_paymos.problem_details import ProblemDetails

    # HIGH-1: Allow trailing chars in X-* sensitive headers
    hdrs = problem_response_headers(
        {
            "X-Secret-Id": "sec_1",
            "X-Client-Key-2": "pk_test_123",
            "X-Auth-User": "alice",
            "X-Session-Token": "sess_1",
            "X-Password-Hash": "hash_1",
            "X-Cookie-Jar": "c=1",
            "X-Credential-Ref": "cred_1",
            "X-Signature-V2": "sig_1",
            "X-Request-Id": "req_safe_42",
        }
    )
    for blocked in (
        "X-Secret-Id",
        "X-Client-Key-2",
        "X-Auth-User",
        "X-Session-Token",
        "X-Password-Hash",
        "X-Cookie-Jar",
        "X-Credential-Ref",
        "X-Signature-V2",
    ):
        assert blocked not in hdrs
    assert hdrs["X-Request-Id"] == "req_safe_42"

    # MEDIUM-2: Strict str validation raising TypeError + FieldError.__repr__ with field=None
    fe_none = FieldError(code="invalid_field", message="Bad value.")
    assert "field=None" in repr(fe_none)
    assert "field=''" not in repr(fe_none)

    with pytest.raises(TypeError):
        FieldError(code=123, message="bad")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        FieldError(code="invalid_field", message=123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        FieldError(code="invalid_field", message="bad", field=99)  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        ProblemDetails(type=123, title="Bad", status=400, detail="d", code="bad")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ProblemDetails(type="about:blank", title=123, status=400, detail="d", code="bad")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ProblemDetails(type="about:blank", title="Bad", status=400, detail=123, code="bad")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ProblemDetails(type="about:blank", title="Bad", status=400, detail="d", code=123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ProblemDetails(type="about:blank", title="Bad", status=400, detail="d", code="bad", instance=123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ProblemDetails(type="about:blank", title="Bad", status=400, detail="d", code="bad", trace_id=123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_problem_details(400, 123, "bad")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_problem_details(400, "bad_request", 123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_problem_details(400, "bad_request", "bad", title=123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_problem_details(400, "bad_request", "bad", instance=123)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        build_problem_details(400, "bad_request", "bad", trace_id=123)  # type: ignore[arg-type]


def test_webhook_memoryview_nbytes_cap_max_body_order_and_exceeds_stopword() -> None:
    """MEDIUM-1 & MEDIUM-3 regressions: 'exceeds' stopword, memoryview.nbytes pre-cap, max_body_bytes order."""
    # MEDIUM-1: WebhookPayloadError message containing "token exceeds" must NEVER self-redact
    err = WebhookPayloadError("JSON integer token exceeds maximum allowed length.")
    assert str(err) == "JSON integer token exceeds maximum allowed length."
    assert "[REDACTED]" not in str(err)

    # MEDIUM-3: validate max_body_bytes BEFORE checking body length in decode_and_validate_payload
    with pytest.raises(ValueError):
        decode_and_validate_payload(b"x" * (1_048_576 + 10), max_body_bytes=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        decode_and_validate_payload(b"{}", max_body_bytes=0)

    # MEDIUM-3: multi-byte-item memoryview checked via .nbytes at all 4 pre-cap sites
    # len(mv) == 250_000 (< 1 MiB) while mv.nbytes == 2_000_000 (> 1 MiB)!
    mv_big = memoryview(b"A" * 2_000_000).cast("Q")
    assert len(mv_big) == 250_000
    assert mv_big.nbytes == 2_000_000

    sig = build_webhook_signature_header(PRIMARY_SECRET, 1700000000, VALID_EVENT_BODY)
    valid_headers = {
        "Content-Type": "application/json; charset=utf-8",
        "X-Webhook-Signature": sig,
    }
    with pytest.raises(WebhookPayloadTooLargeError):
        validate_http_webhook_request(method="POST", headers=valid_headers, raw_body=mv_big)  # type: ignore[arg-type]

    res_mv = verify_webhook_signature_detailed(
        mv_big,  # type: ignore[arg-type]
        sig,
        PRIMARY_SECRET,
        now_seconds=1700000000,
    )
    assert res_mv.valid is False
    assert res_mv.reason == "payload_too_large"

    with pytest.raises(WebhookPayloadTooLargeError):
        strict_json_loads(mv_big)  # type: ignore[arg-type]

    with pytest.raises(WebhookPayloadTooLargeError):
        decode_and_validate_payload(mv_big)  # type: ignore[arg-type]
