"""Comprehensive tests for PaymosProvider(BaseProvider), Faker seed determinism, and parameter validation."""

from __future__ import annotations

import json
import re
from decimal import Decimal

import pytest
from faker import Faker
from faker.providers import BaseProvider

from faker_paymos import (
    API_BASE_URL,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    OPEN_INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    REDACTED,
    STABLECOINS,
    TERMINAL_INVOICE_STATUSES,
    WEBHOOK_EVENTS,
    WITHDRAWAL_NETWORKS,
    InvoiceStatus,
    KeyEnvironment,
    KeyRole,
    PaymosProvider,
    Provider,
    SignedApiRequestFixture,
    SignedWebhookFixture,
    can_transition_invoice_status,
    currency_minor_units,
    is_valid_checkout_url,
    parse_problem_details,
    sign_request,
    strict_json_loads,
    validate_problem_type_uri,
    validate_resource_id,
    verify_http_webhook_request,
    verify_webhook_signature_detailed,
)


def _make_faker(seed: int = 12345, *, mode: str = "class") -> Faker:
    if mode == "includes":
        fake = Faker(includes=["faker_paymos"])
    elif mode == "alias":
        fake = Faker()
        fake.add_provider(Provider)
    else:
        fake = Faker()
        fake.add_provider(PaymosProvider)
    fake.seed_instance(seed)
    return fake


def test_provider_inheritance_and_registration_modes() -> None:
    assert issubclass(PaymosProvider, BaseProvider)
    assert Provider is PaymosProvider

    f_cls = _make_faker(2026, mode="class")
    f_alias = _make_faker(2026, mode="alias")
    f_inc = _make_faker(2026, mode="includes")
    assert f_cls.paymos_stablecoin() == f_alias.paymos_stablecoin() == f_inc.paymos_stablecoin()
    assert f_cls.paymos_resource_id() == f_alias.paymos_resource_id() == f_inc.paymos_resource_id()
    assert f_cls.paymos_signed_webhook() == f_alias.paymos_signed_webhook() == f_inc.paymos_signed_webhook()
    assert f_cls.paymos_signed_api_request() == f_alias.paymos_signed_api_request() == f_inc.paymos_signed_api_request()


def test_global_and_instance_seed_determinism() -> None:
    def _sample_all(fake: Faker) -> tuple[object, ...]:
        return (
            fake.paymos_stablecoin(),
            fake.paymos_gold_asset(),
            fake.paymos_crypto_asset(),
            fake.paymos_fiat_currency(),
            fake.paymos_fiat_currency(0),
            fake.paymos_fiat_currency(2),
            fake.paymos_fiat_currency(3),
            fake.paymos_network("deposit"),
            fake.paymos_network("withdrawal"),
            fake.paymos_network("payment_channel"),
            fake.paymos_amount("XAUT"),
            fake.paymos_amount("JPY"),
            fake.paymos_amount("KWD"),
            fake.paymos_resource_id("inv_"),
            fake.paymos_checkout_url(),
            fake.paymos_invoice_status(),
            fake.paymos_invoice_lifecycle(),
            fake.paymos_webhook_event_type(),
            fake.paymos_webhook_event(),
            fake.paymos_signed_webhook(),
            fake.paymos_problem_details(),
            fake.paymos_signed_api_request(),
        )

    # Instance seeding determinism
    f1 = _make_faker(987654)
    f2 = _make_faker(987654)
    assert _sample_all(f1) == _sample_all(f2)

    # Global Faker.seed(...) determinism
    Faker.seed(424242)
    g1 = Faker()
    g1.add_provider(PaymosProvider)
    seq1 = _sample_all(g1)

    Faker.seed(424242)
    g2 = Faker()
    g2.add_provider(PaymosProvider)
    seq2 = _sample_all(g2)
    assert seq1 == seq2


def test_assets_fiats_networks_and_exact_decimal_amounts() -> None:
    fake = _make_faker(101)

    # Exact 4 stablecoins strictly separate from gold-backed XAUT
    seen_stables = {fake.paymos_stablecoin() for _ in range(100)}
    assert seen_stables == set(STABLECOINS) == {"USDT", "USDC", "USD1", "DAI"}
    assert "XAUT" not in seen_stables

    seen_gold = {fake.paymos_gold_asset() for _ in range(10)}
    assert seen_gold == set(GOLD_BACKED_ASSETS) == {"XAUT"}

    seen_crypto = {fake.paymos_crypto_asset() for _ in range(120)}
    assert seen_crypto == set(CRYPTO_CURRENCIES) == {"USDT", "USDC", "USD1", "DAI", "XAUT"}

    # Exact 45 ISO 4217 fiats split 4 (0dp) + 2 (3dp) + 39 (2dp)
    assert len(FIAT_CURRENCIES) == 45
    seen_0 = {fake.paymos_fiat_currency(0) for _ in range(80)}
    assert seen_0 == {"JPY", "KRW", "VND", "CLP"}
    seen_3 = {fake.paymos_fiat_currency(3) for _ in range(40)}
    assert seen_3 == {"BHD", "KWD"}
    seen_2 = {fake.paymos_fiat_currency(2) for _ in range(600)}
    expected_2 = {c for c, dp in FIAT_MINOR_UNITS.items() if dp == 2}
    assert len(expected_2) == 39
    assert seen_2 == expected_2
    assert len(seen_0 | seen_2 | seen_3) == 45

    # Exact 13 deposit networks vs 11 withdrawal & payment_channel networks (NEAR/SUI excluded)
    assert len(DEPOSIT_NETWORKS) == 13
    assert len(WITHDRAWAL_NETWORKS) == 11
    assert len(PAYMENT_CHANNEL_NETWORKS) == 11
    seen_dep = {fake.paymos_network("deposit") for _ in range(300)}
    assert seen_dep == set(DEPOSIT_NETWORKS)
    seen_wdr = {fake.paymos_network("withdrawal") for _ in range(300)}
    assert seen_wdr == set(WITHDRAWAL_NETWORKS)
    assert "NEAR" not in seen_wdr and "SUI" not in seen_wdr
    seen_pc = {fake.paymos_network("payment_channel") for _ in range(300)}
    assert seen_pc == set(PAYMENT_CHANNEL_NETWORKS)
    assert "NEAR" not in seen_pc and "SUI" not in seen_pc
    seen_do = {fake.paymos_network("deposit_only") for _ in range(40)}
    assert seen_do == set(DEPOSIT_ONLY_NETWORKS) == {"NEAR", "SUI"}

    # Exact fixed-decimal minor units (0/2/3/6 dp), zero floats
    for cur, expected_dp in (("JPY", 0), ("USD", 2), ("USDT", 2), ("KWD", 3), ("XAUT", 6)):
        amt = fake.paymos_amount(cur, min_minor=1, max_minor=9_999_999)
        assert isinstance(amt, str)
        assert currency_minor_units(cur) == expected_dp
        if expected_dp == 0:
            assert "." not in amt and amt.isdigit()
        else:
            whole, frac = amt.split(".")
            assert whole.isdigit() and len(frac) == expected_dp
            assert Decimal(amt) > 0


def test_resource_ids_checkout_urls_statuses_and_lifecycles() -> None:
    fake = _make_faker(202)

    # Resource IDs
    for pref in ("inv_", "evt_", "wdr_", "pch_", "ord_", "inv_orders_live_", ""):
        rid = fake.paymos_resource_id(pref)
        assert validate_resource_id(rid) == rid
        assert 1 <= len(rid) <= 128
        if pref:
            assert rid.startswith(pref)

    # Checkout URLs
    u_long = fake.paymos_checkout_url("checkout.paymos.io", "inv_demo_42")
    assert u_long == "https://checkout.paymos.io/invoice/inv_demo_42"
    assert is_valid_checkout_url(u_long)

    u_short = fake.paymos_checkout_url("pay.paymos.io", "inv_demo_42")
    assert u_short == "https://pay.paymos.io/i/inv_demo_42"
    assert is_valid_checkout_url(u_short)

    for _ in range(30):
        u_any = fake.paymos_checkout_url()
        assert is_valid_checkout_url(u_any)

    # Invoice statuses & monotonic lifecycles
    seen_all_st = {fake.paymos_invoice_status() for _ in range(200)}
    assert seen_all_st == set(INVOICE_STATUSES)
    seen_term = {fake.paymos_invoice_status(terminal=True) for _ in range(100)}
    assert seen_term == set(TERMINAL_INVOICE_STATUSES)
    seen_open = {fake.paymos_invoice_status(terminal=False) for _ in range(100)}
    assert seen_open == set(OPEN_INVOICE_STATUSES)

    for st in INVOICE_STATUSES:
        chain = fake.paymos_invoice_lifecycle(final_status=st)
        assert chain[-1] == st
        assert chain[0] == "awaiting_client"
        for idx in range(len(chain) - 1):
            assert chain[idx] != chain[idx + 1]
            assert can_transition_invoice_status(chain[idx], chain[idx + 1])

    enum_chain = fake.paymos_invoice_lifecycle(final_status=InvoiceStatus.PAID)
    assert enum_chain[-1] == "paid"


def test_webhook_events_and_signed_webhooks_single_and_dual_secret() -> None:
    fake = _make_faker(303)

    # All 18 canonical webhook event types
    assert len(WEBHOOK_EVENTS) == 18
    seen_types = {fake.paymos_webhook_event_type() for _ in range(400)}
    assert seen_types == set(WEBHOOK_EVENTS)

    for ev_type in WEBHOOK_EVENTS:
        ev = fake.paymos_webhook_event(ev_type, is_test=True, occurred_at=1_700_000_500)
        assert ev["event_type"] == ev_type
        assert ev["version"] == 1
        assert ev["occurred_at"] == 1_700_000_500
        assert ev["data"]["is_test"] is True

        # Withdrawal & payment_channel events must NEVER emit NEAR or SUI
        if ev_type.startswith(("withdrawal.", "payment_channel.")):
            assert ev["data"]["network"] not in ("NEAR", "SUI")

        # Strict RFC 8259 JSON round-trip preserves null values
        raw_json = json.dumps(ev, separators=(",", ":"), ensure_ascii=False)
        parsed = strict_json_loads(raw_json)
        assert parsed == ev

    # MEDIUM-4: invoice.paid_late must have terminal status in ("expired", "underpaid"), NEVER "paid",
    # and include paid_late_at == occurred_at with is_final == True
    seen_late_statuses = set()
    for _ in range(40):
        ev_late = fake.paymos_webhook_event("invoice.paid_late", occurred_at=1_700_000_777)
        st = ev_late["data"]["status"]
        assert st in ("expired", "underpaid")
        assert st != "paid"
        assert ev_late["data"]["is_final"] is True
        assert ev_late["data"]["paid_late_at"] == 1_700_000_777
        seen_late_statuses.add(st)
    assert seen_late_statuses == {"expired", "underpaid"}

    # Single-secret signed webhook verifies via full HTTP framing verifier
    fx = fake.paymos_signed_webhook("invoice.paid", timestamp=1_700_000_123)
    assert isinstance(fx, SignedWebhookFixture)
    assert fx.secret.startswith("whsec_test_")
    assert fx.previous_secret is None
    assert re.fullmatch(r"t=1700000123,v1=[0-9a-f]{64}", fx.signature_header)
    event, vr = verify_http_webhook_request(
        method="POST",
        headers=fx.headers,
        raw_body=fx.raw_body,
        secret=fx.secret,
        now_seconds=fx.timestamp,
        require_known_event_type=True,
    )
    assert vr.valid is True
    assert vr.matched_secret_slot == "primary"
    assert event.event_id == fx.event_id
    # Redacted repr never leaks secret or signature
    assert fx.secret not in repr(fx)
    assert fx.signature_header not in repr(fx)
    assert REDACTED in repr(fx)

    # Dual-secret rotation signed webhook verifies against both primary and previous slots
    prev_sec = "whsec_test_prev_rot_999"
    cur_sec = "whsec_test_curr_rot_888"
    fx_rot = fake.paymos_signed_webhook(
        "withdrawal.completed",
        secret=cur_sec,
        previous_secret=prev_sec,
        timestamp=1_700_000_999,
        is_test=False,
    )
    assert fx_rot.signature_header.count(",v1=") == 2
    assert fx_rot.payload["data"]["is_test"] is False
    vr_primary = verify_webhook_signature_detailed(
        fx_rot.raw_body,
        fx_rot.signature_header,
        cur_sec,
        now_seconds=fx_rot.timestamp,
    )
    assert vr_primary.valid is True
    assert vr_primary.matched_secret_slot == "primary"

    vr_prev = verify_webhook_signature_detailed(
        fx_rot.raw_body,
        fx_rot.signature_header,
        "whsec_test_brand_new_secret",
        previous_secret=prev_sec,
        now_seconds=fx_rot.timestamp,
    )
    assert vr_prev.valid is True
    assert vr_prev.matched_secret_slot == "previous"


def test_problem_details_and_signed_api_requests() -> None:
    fake = _make_faker(404)

    for status in (400, 401, 403, 404, 409, 422, 429, 500, 503):
        pd_dict = fake.paymos_problem_details(status=status)
        assert isinstance(pd_dict, dict)
        assert pd_dict["status"] == status
        assert pd_dict["type"].startswith("https://paymos.io/docs/errors/codes#")
        assert validate_problem_type_uri(pd_dict["type"])
        parsed = parse_problem_details(json.dumps(pd_dict), expected_status=status)
        assert parsed is not None
        assert parsed.status == status
        assert parsed.code == pd_dict["code"]

        pd_json = fake.paymos_problem_details(status=status, as_json=True)
        assert isinstance(pd_json, str)
        parsed_j = parse_problem_details(pd_json, expected_status=status)
        assert parsed_j is not None

    # Signed API v1 requests: canonical routes ONLY, matching Payment/Payout roles & sandbox/live envs
    req_bal = fake.paymos_signed_api_request("/v1/balances", sandbox=True, timestamp=1_700_000_000)
    assert isinstance(req_bal, SignedApiRequestFixture)
    assert req_bal.base_url == API_BASE_URL == "https://api.paymos.io"
    assert req_bal.method == "GET"
    assert req_bal.path == "/v1/balances"
    assert req_bal.body == ""
    assert req_bal.body_hash == ""
    assert req_bal.role is KeyRole.PAYOUT
    assert req_bal.environment is KeyEnvironment.SANDBOX
    assert req_bal.api_key.startswith("rk_test_")
    assert req_bal.api_secret.startswith("sk_test_")
    # Re-signing reproduces exact signature
    resigned = sign_request(
        req_bal.api_key,
        req_bal.api_secret,
        req_bal.timestamp,
        req_bal.method,
        req_bal.path,
        query=req_bal.query,
        body=req_bal.body,
    )
    assert resigned.signature == req_bal.signature
    # Redacted repr hides secret and authorization
    assert req_bal.api_secret not in repr(req_bal)
    assert req_bal.signature not in repr(req_bal)

    req_inv_live = fake.paymos_signed_api_request("/v1/invoices", sandbox=False, timestamp=1_700_000_010)
    assert req_inv_live.role is KeyRole.PAYMENT
    assert req_inv_live.environment is KeyEnvironment.LIVE
    assert req_inv_live.api_key.startswith("pk_live_")
    assert req_inv_live.api_secret.startswith("sk_live_")
    assert req_inv_live.headers["Content-Type"] == "application/json"

    req_inv_get = fake.paymos_signed_api_request("/v1/invoices/inv_sample_1", sandbox=True)
    assert req_inv_get.method == "GET"
    assert req_inv_get.body_hash == ""
    assert req_inv_get.role is KeyRole.PAYMENT

    req_sim = fake.paymos_signed_api_request(
        "/v1/sandbox/invoices/inv_sample_1/simulate-payment",
        sandbox=True,
    )
    assert req_sim.method == "POST"
    assert req_sim.role is KeyRole.PAYMENT
    assert req_sim.api_key.startswith("pk_test_")

    # Default random route pool NEVER produces nonexistent /v1/sandbox/balances or /v1/sandbox/invoices
    for _ in range(80):
        fx_req = fake.paymos_signed_api_request(sandbox=True)
        assert fx_req.base_url == API_BASE_URL
        assert not fx_req.path.startswith("/v1/sandbox/balances")
        assert fx_req.path != "/v1/sandbox/invoices"


def test_strict_parameter_validation_rejects_booleans_and_invalid_inputs() -> None:
    fake = _make_faker(505)

    # Reject bool passed as int
    with pytest.raises(ValueError):
        fake.paymos_fiat_currency(minor_units=True)
    with pytest.raises(ValueError):
        fake.paymos_fiat_currency(minor_units=False)
    with pytest.raises(ValueError):
        fake.paymos_fiat_currency(minor_units=6)

    with pytest.raises(ValueError):
        fake.paymos_network("unknown_scope")
    with pytest.raises(ValueError):
        fake.paymos_network(123)  # type: ignore[arg-type]

    with pytest.raises(ValueError):
        fake.paymos_amount("USD", min_minor=True)
    with pytest.raises(ValueError):
        fake.paymos_amount("USD", max_minor=False)
    with pytest.raises(ValueError):
        fake.paymos_amount("USD", min_minor=-1)
    with pytest.raises(ValueError):
        fake.paymos_amount("USD", min_minor=500, max_minor=100)
    with pytest.raises(ValueError):
        fake.paymos_amount("BTC")

    # Resource ID rejects credential prefixes and malformed prefixes
    for bad_prefix in ("pk_", "rk_", "sk_", "rs_", "whsec_", "wgt_", "PK_", "inv_sk_", "-bad", "_bad", "a/b"):
        with pytest.raises(ValueError):
            fake.paymos_resource_id(bad_prefix)

    # Checkout URL rejects unallowlisted hosts and credential IDs
    for bad_host in ("paymos.io", "evil.example", "https://checkout.paymos.io", 123):
        with pytest.raises(ValueError):
            fake.paymos_checkout_url(host=bad_host)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        fake.paymos_checkout_url(invoice_id="pk_test_leak")

    # Invoice status & lifecycle validation
    with pytest.raises(ValueError):
        fake.paymos_invoice_status(terminal=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        fake.paymos_invoice_lifecycle(final_status="completed")

    # Webhook event & signed webhook validation
    with pytest.raises(ValueError):
        fake.paymos_webhook_event("invoice.unknown")
    with pytest.raises(ValueError):
        fake.paymos_webhook_event("invoice.paid", is_test=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        fake.paymos_webhook_event("invoice.paid", occurred_at=True)
    with pytest.raises(ValueError):
        fake.paymos_webhook_event("invoice.paid", occurred_at=0)
    with pytest.raises(ValueError):
        fake.paymos_signed_webhook("invoice.paid", timestamp=False)
    with pytest.raises(ValueError):
        fake.paymos_signed_webhook("invoice.paid", secret="bad_secret_no_prefix")
    with pytest.raises(ValueError):
        fake.paymos_signed_webhook("invoice.paid", previous_secret="pk_test_not_whsec")

    # ProblemDetails validation
    with pytest.raises(ValueError):
        fake.paymos_problem_details(status=True)
    with pytest.raises(ValueError):
        fake.paymos_problem_details(status=200)
    with pytest.raises(ValueError):
        fake.paymos_problem_details(status=400, as_json="yes")  # type: ignore[arg-type]

    # Signed API request validation: rejects nonexistent sandbox routes, /v1/time, live on sandbox, bools
    for bad_path in (
        "/v1/sandbox/balances",
        "/v1/sandbox/invoices",
        "/v1/sandbox/withdrawals",
        "/v1/time",
        "/v1/system/time",
        "/v2/invoices",
        "/v1/invoices/inv_1%252fadmin",
    ):
        with pytest.raises(ValueError):
            fake.paymos_signed_api_request(bad_path, sandbox=True)

    with pytest.raises(ValueError):
        fake.paymos_signed_api_request(
            "/v1/sandbox/invoices/inv_1/simulate-payment",
            sandbox=False,
        )
    with pytest.raises(ValueError):
        fake.paymos_signed_api_request("/v1/balances", sandbox="true")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        fake.paymos_signed_api_request("/v1/balances", timestamp=True)
