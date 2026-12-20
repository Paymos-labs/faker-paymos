# faker-paymos

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

A [Faker](https://faker.readthedocs.io/) community provider for generating deterministic, schema-accurate test fixtures for the [Paymos](https://paymos.io/) Merchant API v1, signed webhooks (`X-Webhook-Signature`), Hosted Checkout URLs, RFC 9457 `ProblemDetails` responses, and HMAC-SHA256 API requests.

## Features

- **100% deterministic under `Faker.seed(...)` / `fake.seed_instance(...)`**: Every provider method draws exclusively from `self.generator.random`.
- **Single sole runtime dependency**: `Faker>=24.0,<41` (Python `>= 3.10`, typed with `py.typed`).
- **Exact Paymos product catalog**:
  - **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI`; 2 invoice decimals) kept strictly separate from **gold-backed `XAUT`** (6 invoice decimals).
  - **45 ISO 4217 fiat invoicing currencies** with exact minor units (`0` dp: `JPY`, `KRW`, `VND`, `CLP`; `3` dp: `BHD`, `KWD`; `2` dp: exact 39 others).
  - **13 mainnet deposit networks** and **11 withdrawal / Payment Channel networks** (`NEAR` and `SUI` are deposit-only).
  - **9 wire `InvoiceStatus` values** with strictly monotonic lifecycle transition chains.
  - **18 canonical webhook event types** matching the Paymos envelope schema (`event_id`, `event_type`, `version`, `occurred_at`, `data`).
- **Zero-drift API & webhook security helpers**:
  - Single shared API host (`https://api.paymos.io`) for both Production (`pk_live_*` / `rk_live_*`) and Sandbox (`pk_test_*` / `rk_test_*`).
  - Allowlisted Hosted Checkout URLs (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
  - Constant-time, branchless `X-Webhook-Signature` verification (`t={unix},v1={64-lower-hex}`) supporting single and rotated dual secrets (`previous_secret`), strict HTTP framing validation, RFC 8259 JSON parsing, RFC 9457 `ProblemDetails`, and O(N) fail-closed secret redaction.

## Installation

```bash
pip install faker-paymos
```

## Quick Start

```python
from faker import Faker
from faker_paymos import PaymosProvider, verify_http_webhook_request

fake = Faker()
fake.add_provider(PaymosProvider)
fake.seed_instance(12345)

# Assets, fiat currencies, networks, and exact Decimal amounts (zero floats)
stablecoin = fake.paymos_stablecoin()                  # e.g. "USDT" (USDT/USDC/USD1/DAI)
gold_asset = fake.paymos_gold_asset()                  # "XAUT" (6 decimals)
fiat_3dp = fake.paymos_fiat_currency(minor_units=3)    # "BHD" or "KWD"
withdrawal_net = fake.paymos_network("withdrawal")     # 11 networks (never NEAR or SUI)
amount = fake.paymos_amount("XAUT")                    # e.g. "1.250000"

# Hosted Checkout URLs and monotonic invoice lifecycles
invoice_id = fake.paymos_resource_id("inv_")
checkout_url = fake.paymos_checkout_url(invoice_id=invoice_id)
lifecycle = fake.paymos_invoice_lifecycle(final_status="paid")
# ["awaiting_client", "awaiting_payment", "confirming", "paid"]

# Signed Paymos webhook fixtures (single or dual-secret rotation)
webhook = fake.paymos_signed_webhook("invoice.paid")
event, result = verify_http_webhook_request(
    method="POST",
    headers=webhook.headers,
    raw_body=webhook.raw_body,
    secret=webhook.secret,
    now_seconds=webhook.timestamp,
)
assert result.valid is True
assert event.event_type == "invoice.paid"

# RFC 9457 ProblemDetails and signed Merchant API v1 request fixtures
problem = fake.paymos_problem_details(status=400)
signed_req = fake.paymos_signed_api_request("/v1/balances", sandbox=True)
assert signed_req.base_url == "https://api.paymos.io"
assert signed_req.api_key.startswith("rk_test_")
```

You can also load the provider via Faker's built-in `includes` mechanism or the standard `Provider` alias:

```python
from faker import Faker
from faker_paymos import Provider

# Option 1: standard Provider alias
fake = Faker()
fake.add_provider(Provider)

# Option 2: Faker(includes=...) auto-discovery via faker_paymos.Provider
fake_auto = Faker(includes=["faker_paymos"])
```

## Provider Methods

| Method | Description |
| --- | --- |
| `paymos_stablecoin()` | Exact 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`; 2dp). |
| `paymos_gold_asset()` | Gold-backed asset (`XAUT`; 6dp). |
| `paymos_crypto_asset()` | All 5 supported crypto assets (4 stablecoins + `XAUT`). |
| `paymos_fiat_currency(minor_units=None)` | Exact 45 ISO 4217 fiats, optionally filtered by `0`, `2`, or `3` decimals. |
| `paymos_network(scope="deposit")` | 13 deposit networks (`"deposit"`), 11 withdrawal/channel networks (`"withdrawal"`, `"payment_channel"`), or deposit-only (`"deposit_only"`). |
| `paymos_amount(currency=None, *, min_minor=1, max_minor=100_000_00)` | Exact `Decimal`-scaled fixed-decimal string matching currency minor units. |
| `paymos_resource_id(prefix="inv_")` | Valid Paymos resource ID (`1..128` ASCII), rejecting credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`). |
| `paymos_checkout_url(host=None, invoice_id=None)` | Allowlisted `https://checkout.paymos.io/invoice/{id}` or `https://pay.paymos.io/i/{id}`. |
| `paymos_invoice_status(*, terminal=None)` | Exact 9 wire `InvoiceStatus` values (all, open-only, or terminal-only). |
| `paymos_invoice_lifecycle(*, final_status=None)` | Deterministic valid monotonic status transition chain. |
| `paymos_webhook_event_type()` | Exact 18 canonical Paymos webhook event types. |
| `paymos_webhook_event(event_type=None, *, is_test=True, occurred_at=None)` | Valid RFC 8259 webhook envelope dict with `is_test` and nullable fields preserved. |
| `paymos_signed_webhook(event_type=None, *, secret=None, previous_secret=None, timestamp=None, is_test=True)` | `SignedWebhookFixture` with valid `X-Webhook-Signature` (single or dual-`v1=` rotation). |
| `paymos_problem_details(status=None, *, as_json=False)` | Valid RFC 9457 `ProblemDetails` dict or JSON string with `https://paymos.io/docs/errors/codes#<code>`. |
| `paymos_signed_api_request(path=None, *, sandbox=True, timestamp=None)` | `SignedApiRequestFixture` targeting canonical `/v1/...` routes on `https://api.paymos.io` with matching Payment/Payout key roles. |

## Documentation & Resources

- [Paymos Overview](https://paymos.io/docs/overview)
- [Paymos Testing & Sandbox Guide](https://paymos.io/docs/testing)
- [Paymos Server SDKs](https://paymos.io/docs/server-sdks)
- [Paymos Webhooks](https://paymos.io/docs/webhooks)
- [Verifying Webhook Signatures](https://paymos.io/docs/webhooks/verify)
- [Paymos Error Codes (RFC 9457)](https://paymos.io/docs/errors/codes)

## License

MIT License — see [LICENSE](LICENSE).
