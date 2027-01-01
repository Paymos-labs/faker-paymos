# Changelog

All notable changes to `faker-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.1] - 2027-01-01

- fix(plugins): normalize LF contract SHA-256 across 38 plugins and dynamic POM JAR versions in 8 Java CIs

## [1.0.0] - 2026-12-20

### Added
- `PaymosProvider` (`faker.providers.BaseProvider` subclass, also exported as `Provider`) for deterministic synthetic Paymos test data generation via `Faker.seed(...)` and `fake.seed_instance(...)`:
  - `paymos_stablecoin()` (4 stablecoins: `USDT`, `USDC`, `USD1`, `DAI`; 2dp) strictly separate from `paymos_gold_asset()` (`XAUT`; 6dp) and `paymos_crypto_asset()` (all 5).
  - `paymos_fiat_currency(minor_units=None)` across all 45 ISO 4217 invoicing currencies (`0dp`: `JPY`/`KRW`/`VND`/`CLP`, `3dp`: `BHD`/`KWD`, `2dp`: exact 39 others).
  - `paymos_network(scope="deposit")` covering 13 mainnet deposit networks vs. 11 withdrawal / Payment Channel networks (excluding deposit-only `NEAR` and `SUI`).
  - `paymos_amount(...)` using exact `Decimal` minor-unit scaling with zero floating-point math.
  - `paymos_resource_id(prefix="inv_")` rejecting credential prefixes (`pk_`, `rk_`, `sk_`, `rs_`, `whsec_`, `wgt_`).
  - `paymos_checkout_url(host=None, invoice_id=None)` strictly allowlisted to `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`.
  - `paymos_invoice_status(terminal=None)` and `paymos_invoice_lifecycle(final_status=None)` enforcing monotonic wire status transitions across all 9 Paymos invoice statuses.
  - `paymos_webhook_event_type()`, `paymos_webhook_event(...)`, and `paymos_signed_webhook(...)` covering all 18 canonical Paymos webhook events with valid `X-Webhook-Signature` single and dual-secret rotation headers.
  - `paymos_problem_details(status=None, as_json=False)` emitting strict RFC 9457 `ProblemDetails` payloads with `https://paymos.io/docs/errors/codes#<code>` URIs and zero secrets.
  - `paymos_signed_api_request(path=None, sandbox=True, timestamp=None)` targeting canonical `/v1/...` routes on `https://api.paymos.io` with matching Payment (`pk_*`) and Payout (`rk_*`) key roles.
- Hardened core modules (`catalog`, `signer`, `webhook`, `problem_details`, `redactor`) aligned with all 20/20 Paymos Merchant API v1 conformance vectors.
