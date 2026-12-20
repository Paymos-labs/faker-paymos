"""Catalog, origin lock, double-encoded path rejection, checkout allowlist, and signer tests."""

from __future__ import annotations

import pytest

from faker_paymos.catalog import (
    API_BASE_URL,
    Catalog,
    build_hosted_checkout_url,
    format_minor_amount,
    is_valid_checkout_url,
    validate_api_base_url,
    validate_api_path,
    validate_resource_id,
)
from faker_paymos.signer import (
    canonicalize_query,
    is_unsigned_route,
    sign_request,
)


def test_validate_api_path_rejects_double_encoded_slash_and_traversal() -> None:
    assert validate_api_path("/v1/invoices") == "/v1/invoices"
    assert validate_api_path("/v1/invoices/inv_orders_live_1") == "/v1/invoices/inv_orders_live_1"
    assert validate_api_path("/v1/invoices/rate%25") == "/v1/invoices/rate%25"

    for bad_path in (
        "/v1/invoices/inv_1%252fadmin",
        "/v1/invoices/inv_1%252Fadmin",
        "/v1/invoices/%252e%252e/balances",
        "/v1/invoices/inv_1%253bfoo=1",
        "/v1/invoices/inv_1%2500",
        "/v1/invoices/inv_1%2G",
        "/v1/invoices//inv_1",
        "/v1/invoices/inv_1;jsessionid=1",
        "/v1/invoices/pk_test_leak",
    ):
        with pytest.raises(ValueError):
            validate_api_path(bad_path)


def test_origin_lock_and_checkout_url_allowlist() -> None:
    assert validate_api_base_url("https://api.paymos.io") == API_BASE_URL
    assert validate_api_base_url("https://API.PAYMOS.IO/") == API_BASE_URL
    assert validate_api_base_url("http://127.0.0.1:8080", allow_loopback_http=True) == "http://127.0.0.1:8080"
    assert validate_api_base_url("http://[::1]:8080", allow_loopback_http=True) == "http://[::1]:8080"

    for bad_origin in (
        "http://api.paymos.io",
        "https://api.paymos.io:443",
        "https://api.paymos.io/v1",
        "https://evil.example",
        "http://127.0.0.1:8080",
    ):
        with pytest.raises(ValueError):
            validate_api_base_url(bad_origin)

    # Benign IDs preserved; bare credential prefixes rejected
    for benign in ("inv_orders_live_1", "orders_live_1", "task_live_1"):
        assert validate_resource_id(benign) == benign
        assert is_valid_checkout_url(build_hosted_checkout_url(benign)) is True
        assert is_valid_checkout_url(build_hosted_checkout_url(benign, short=True)) is True

    for bad_id in ("pk_1", "rk_1", "sk_1", "rs_1", "whsec_1", "wgt_1"):
        with pytest.raises(ValueError):
            validate_resource_id(bad_id)

    assert is_valid_checkout_url("https://example.com/invoice/inv_1") is False
    assert is_valid_checkout_url("https://checkout.paymos.io/i/inv_1") is False
    assert is_valid_checkout_url("https://checkout.paymos.io/invoice/inv_1?x=1") is False


def test_signer_route_vs_role_and_decimal_formatting() -> None:
    assert is_unsigned_route("/v1/time") is True
    assert is_unsigned_route("/v1/%74ime") is True

    # /v1/time must never be signed
    with pytest.raises(ValueError):
        sign_request("pk_test_k1", "sk_test_s1", 1700000000, "GET", "/v1/time")

    # Payment key rejected on Payout routes; Payout key rejected on Payment routes
    with pytest.raises(ValueError):
        sign_request("pk_test_k1", "sk_test_s1", 1700000000, "GET", "/v1/balances")
    with pytest.raises(ValueError):
        sign_request("rk_test_k1", "sk_test_s1", 1700000000, "GET", "/v1/invoices")

    # Live/test mismatch rejected; live key rejected on sandbox route
    with pytest.raises(ValueError):
        sign_request("pk_live_k1", "sk_test_s1", 1700000000, "GET", "/v1/invoices")
    with pytest.raises(ValueError):
        sign_request(
            "pk_live_k1",
            "sk_live_s1",
            1700000000,
            "POST",
            "/v1/sandbox/invoices/inv_1/simulate-payment",
        )

    # RFC 3986 encode-before-sort query canonicalization
    assert canonicalize_query({"b": "1", "a": ["2", "1"]}) == "?a=1&a=2&b=1"

    # Catalog & Decimal formatting
    assert Catalog.FEE_STANDARD_PERCENT == "1.0"
    assert Catalog.FEE_ON_REQUEST_MIN_PERCENT == "0.3"
    assert format_minor_amount(100, "JPY") == "100"
    assert format_minor_amount(1050, "USDT") == "10.50"
    assert format_minor_amount(1250, "KWD") == "1.250"
    assert format_minor_amount(50000, "XAUT") == "0.050000"


def test_format_minor_amount_exact_arbitrary_precision_and_rs_secret_rejection() -> None:
    """HIGH-2 & HIGH-3 regressions: exact integer slicing for >28-digit amounts and sk_* only API secrets."""
    from faker_paymos.redactor import (
        REDACTED,
        contains_anchored_secret_prefix,
        redact_secrets,
        validate_api_secret,
        validate_credential_pair,
    )

    # HIGH-2: Exact integer string slicing (zero Decimal precision loss at 10**28 + 1)
    big = 10**28 + 1
    assert format_minor_amount(big, "USDT") == "100000000000000000000000000.01"
    assert format_minor_amount(big, "XAUT") == "10000000000000000000000.000001"
    assert format_minor_amount(big, "KWD") == "10000000000000000000000000.001"
    assert format_minor_amount(big, "JPY") == "10000000000000000000000000001"
    assert format_minor_amount(0, "XAUT") == "0.000000"
    assert format_minor_amount(5, "KWD") == "0.005"

    # HIGH-3: ONLY sk_live_* / sk_test_* accepted as signing secrets; rs_* rejected for signing
    assert validate_api_secret("sk_test_valid123").value == "sandbox"
    assert validate_api_secret("sk_live_valid123").value == "live"
    for bad_rs in ("rs_test_secret99", "rs_live_secret99"):
        with pytest.raises(ValueError):
            validate_api_secret(bad_rs)
        with pytest.raises(ValueError):
            validate_credential_pair("rk_test_k1", bad_rs)
        with pytest.raises(ValueError):
            sign_request("rk_test_k1", bad_rs, 1700000000, "GET", "/v1/balances")

    # rs_* remains defensively redacted and rejected as resource ID prefix
    assert contains_anchored_secret_prefix("rs_") is True
    assert contains_anchored_secret_prefix("rs_test_1") is True
    assert redact_secrets("leaked rs_test_defensive99 here") == f"leaked {REDACTED} here"
