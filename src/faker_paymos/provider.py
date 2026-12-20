"""Genuine ``faker.providers.BaseProvider`` for deterministic Paymos Merchant API v1 test fixtures.

Every method draws exclusively from ``self.generator.random`` so ``Faker.seed(...)`` and
``fake.seed_instance(...)`` produce 100% deterministic, bit-for-bit reproducible fixtures
with zero unseeded randomness or wall-clock drift.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from faker.providers import BaseProvider

from .catalog import (
    API_BASE_URL,
    AUTHORIZATION_SCHEME_PREFIX,
    CHECKOUT_HOSTS,
    CRYPTO_CURRENCIES,
    DEPOSIT_NETWORKS,
    DEPOSIT_ONLY_NETWORKS,
    FIAT_CURRENCIES,
    FIAT_MINOR_UNITS,
    GOLD_BACKED_ASSETS,
    INVOICE_STATUSES,
    MAX_UNIX_TIMESTAMP,
    OPEN_INVOICE_STATUSES,
    PAYMENT_CHANNEL_NETWORKS,
    REFUND_MODES,
    STABLECOINS,
    SUPPORTED_CURRENCIES,
    TERMINAL_INVOICE_STATUSES,
    USER_AGENT,
    WEBHOOK_EVENTS,
    WEBHOOK_SIGNATURE_HEADER,
    WITHDRAWAL_NETWORKS,
    InvoiceStatus,
    build_hosted_checkout_url,
    can_transition_invoice_status,
    format_minor_amount,
    is_invoice_status,
    is_supported_currency,
    is_terminal_invoice_status,
    is_webhook_event,
    validate_api_path,
    validate_checkout_url,
    validate_invoice_id,
    validate_resource_id,
)
from .problem_details import (
    FieldError,
    build_problem_details,
    default_code_for_status,
)
from .redactor import (
    REDACTED,
    KeyEnvironment,
    KeyRole,
    contains_anchored_secret_prefix,
    contains_control_char,
    contains_lone_surrogate,
    mask_key,
    redact_secrets,
    validate_webhook_secret,
)
from .signer import SignedRequest, is_unsigned_route, sign_request
from .webhook import (
    build_webhook_signature_header,
    validate_webhook_envelope,
)

__all__ = (
    "PaymosProvider",
    "Provider",
    "SignedApiRequestFixture",
    "SignedWebhookFixture",
)

_ALNUM_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
_BASE58_CHARS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_LOWER_HEX_CHARS = "0123456789abcdef"
_TON_B64URL_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_NEAR_LABEL_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789"

_MIN_DEFAULT_TS = 1_700_000_000
_MAX_DEFAULT_TS = 1_893_456_000
_MAX_MINOR_AMOUNT = 10**18

_RESOURCE_PREFIX_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,119}\Z", re.ASCII)

_FIAT_BY_MINOR_UNITS: Mapping[int, tuple[str, ...]] = MappingProxyType(
    {
        0: tuple(code for code, dp in FIAT_MINOR_UNITS.items() if dp == 0),
        2: tuple(code for code, dp in FIAT_MINOR_UNITS.items() if dp == 2),
        3: tuple(code for code, dp in FIAT_MINOR_UNITS.items() if dp == 3),
    }
)

_NETWORKS_BY_SCOPE: Mapping[str, tuple[str, ...]] = MappingProxyType(
    {
        "deposit": DEPOSIT_NETWORKS,
        "withdrawal": WITHDRAWAL_NETWORKS,
        "payment_channel": PAYMENT_CHANNEL_NETWORKS,
        "deposit_only": DEPOSIT_ONLY_NETWORKS,
    }
)

_LIFECYCLE_CHAINS: Mapping[str, tuple[tuple[str, ...], ...]] = MappingProxyType(
    {
        "awaiting_client": (("awaiting_client",),),
        "awaiting_payment": (("awaiting_client", "awaiting_payment"),),
        "confirming": (("awaiting_client", "awaiting_payment", "confirming"),),
        "underpaid_waiting": (
            ("awaiting_client", "awaiting_payment", "underpaid_waiting"),
            ("awaiting_client", "awaiting_payment", "confirming", "underpaid_waiting"),
        ),
        "paid": (
            ("awaiting_client", "awaiting_payment", "confirming", "paid"),
            ("awaiting_client", "awaiting_payment", "underpaid_waiting", "confirming", "paid"),
        ),
        "paid_over": (
            ("awaiting_client", "awaiting_payment", "confirming", "paid_over"),
        ),
        "underpaid": (
            ("awaiting_client", "awaiting_payment", "underpaid_waiting", "underpaid"),
            ("awaiting_client", "awaiting_payment", "confirming", "underpaid"),
        ),
        "expired": (
            ("awaiting_client", "expired"),
            ("awaiting_client", "awaiting_payment", "expired"),
            ("awaiting_client", "awaiting_payment", "underpaid_waiting", "expired"),
        ),
        "cancelled": (
            ("awaiting_client", "cancelled"),
            ("awaiting_client", "awaiting_payment", "cancelled"),
        ),
    }
)

_INVOICE_EVENT_TO_STATUS: Mapping[str, str] = MappingProxyType(
    {
        "invoice.awaiting_payment": "awaiting_payment",
        "invoice.confirming": "confirming",
        "invoice.underpaid_waiting": "underpaid_waiting",
        "invoice.paid": "paid",
        "invoice.paid_over": "paid_over",
        "invoice.underpaid": "underpaid",
        "invoice.expired": "expired",
        "invoice.cancelled": "cancelled",
    }
)

_WITHDRAWAL_EVENT_TO_STATUS: Mapping[str, str] = MappingProxyType(
    {
        "withdrawal.created": "created",
        "withdrawal.processing": "signed",
        "withdrawal.completed": "completed",
        "withdrawal.failed": "failed",
        "withdrawal.cancelled": "cancelled",
        "withdrawal.completion_rewound": "signed",
    }
)

_CHANNEL_EVENT_TO_STATUS: Mapping[str, str] = MappingProxyType(
    {
        "payment_channel.deposit.confirming": "confirming",
        "payment_channel.deposit.confirmed": "confirmed",
        "payment_channel.deposit.reorged": "reorged",
    }
)

_PROBLEM_STATUS_CHOICES: tuple[int, ...] = (
    400,
    401,
    403,
    404,
    405,
    409,
    410,
    413,
    415,
    422,
    429,
    500,
    503,
)

_PROBLEM_CODES_BY_STATUS: Mapping[int, tuple[str, ...]] = MappingProxyType(
    {
        400: ("validation_failed", "invalid_payload", "invalid_header", "invalid_amount"),
        401: ("authentication", "invalid_signature", "timestamp_expired"),
        403: ("permission", "forbidden_role", "sandbox_key_required"),
        404: ("not_found", "invoice_not_found", "withdrawal_not_found"),
        405: ("method_not_allowed",),
        409: ("conflict", "idempotency_conflict", "duplicate_event"),
        410: ("gone", "invoice_expired"),
        413: ("payload_too_large",),
        415: ("unsupported_media_type",),
        422: ("validation", "unsupported_network", "invalid_precision"),
        429: ("rate_limit",),
        500: ("server", "internal_error"),
        503: ("unavailable",),
    }
)

_PROBLEM_DETAILS_BY_STATUS: Mapping[int, str] = MappingProxyType(
    {
        400: "Request validation failed.",
        401: "Request signature or API key authentication failed.",
        403: "API key role does not permit this operation.",
        404: "Requested Paymos resource was not found.",
        405: "HTTP method is not allowed for this endpoint.",
        409: "Conflicting request state or idempotency key mismatch.",
        410: "Requested Paymos invoice is no longer active.",
        413: "Request payload exceeds the maximum permitted size.",
        415: "Request media type or content encoding is unsupported.",
        422: "Request entity failed semantic validation.",
        429: "API rate limit exceeded; retry after backoff.",
        500: "Unexpected Paymos server error.",
        503: "Paymos service is temporarily unavailable.",
    }
)

_SAFE_FIELD_NAMES: tuple[str, ...] = (
    "amount",
    "currency",
    "network",
    "address",
    "destination_address",
    "project_id",
    "invoice_id",
    "external_order_id",
    "client_request_id",
    "mode",
)

_SAFE_FIELD_ERROR_SPECS: tuple[tuple[str, str], ...] = (
    ("field_required", "Required."),
    ("invalid_format", "Invalid format."),
    ("invalid_decimal_scale", "Decimal places must match currency minor units."),
    ("unsupported_network", "Network is not supported for this operation."),
    ("out_of_range", "Value is outside permitted bounds."),
)

_SEG_PAT = r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}"

# Exact canonical signed Paymos Merchant API v1 route patterns (aligned with contract.json).
# Explicitly excludes unsigned /v1/time and nonexistent routes such as /v1/sandbox/balances or /v1/sandbox/invoices.
_CANONICAL_SIGNED_ROUTES: tuple[tuple[re.Pattern[str], KeyRole, bool, str], ...] = (
    # Payout key routes (rk_*)
    (re.compile(r"^/v1/balances\Z", re.ASCII), KeyRole.PAYOUT, False, "balances_get"),
    (re.compile(r"^/v1/withdrawals\Z", re.ASCII), KeyRole.PAYOUT, False, "withdrawals_collection"),
    (re.compile(rf"^/v1/withdrawals/{_SEG_PAT}\Z", re.ASCII), KeyRole.PAYOUT, False, "withdrawals_get"),
    (re.compile(rf"^/v1/withdrawals/{_SEG_PAT}/cancel\Z", re.ASCII), KeyRole.PAYOUT, False, "post_empty"),
    (
        re.compile(rf"^/v1/sandbox/withdrawals/{_SEG_PAT}/simulate-completion\Z", re.ASCII),
        KeyRole.PAYOUT,
        True,
        "simulate_withdrawal",
    ),
    # Payment key routes (pk_*)
    (re.compile(r"^/v1/invoices\Z", re.ASCII), KeyRole.PAYMENT, False, "invoices_collection"),
    (re.compile(rf"^/v1/invoices/{_SEG_PAT}\Z", re.ASCII), KeyRole.PAYMENT, False, "invoices_get"),
    (re.compile(rf"^/v1/invoices/{_SEG_PAT}/cancel\Z", re.ASCII), KeyRole.PAYMENT, False, "post_empty"),
    (re.compile(rf"^/v1/invoices/{_SEG_PAT}/confirm-payment\Z", re.ASCII), KeyRole.PAYMENT, False, "post_empty"),
    (re.compile(r"^/v1/payment-channels\Z", re.ASCII), KeyRole.PAYMENT, False, "channels_collection"),
    (re.compile(rf"^/v1/payment-channels/{_SEG_PAT}\Z", re.ASCII), KeyRole.PAYMENT, False, "channels_get"),
    (re.compile(rf"^/v1/payment-channels/{_SEG_PAT}/(?:block|unblock)\Z", re.ASCII), KeyRole.PAYMENT, False, "post_empty"),
    (re.compile(r"^/v1/payment-channel-deposits\Z", re.ASCII), KeyRole.PAYMENT, False, "deposits_list"),
    (re.compile(rf"^/v1/payment-channel-deposits/{_SEG_PAT}\Z", re.ASCII), KeyRole.PAYMENT, False, "deposits_get"),
    (re.compile(r"^/v1/refunds\Z", re.ASCII), KeyRole.PAYMENT, False, "refunds_collection"),
    (re.compile(rf"^/v1/refunds/{_SEG_PAT}\Z", re.ASCII), KeyRole.PAYMENT, False, "refunds_get"),
    (
        re.compile(rf"^/v1/sandbox/invoices/{_SEG_PAT}/simulate-payment\Z", re.ASCII),
        KeyRole.PAYMENT,
        True,
        "simulate_invoice",
    ),
    (
        re.compile(rf"^/v1/sandbox/payment-channels/{_SEG_PAT}/simulate-deposit\Z", re.ASCII),
        KeyRole.PAYMENT,
        True,
        "simulate_deposit",
    ),
    (
        re.compile(rf"^/v1/sandbox/refunds/{_SEG_PAT}/simulate\Z", re.ASCII),
        KeyRole.PAYMENT,
        True,
        "simulate_refund",
    ),
)

_DEFAULT_ROUTE_KINDS: tuple[str, ...] = (
    "balances_get",
    "invoices_post",
    "invoices_list",
    "invoices_get",
    "invoices_cancel",
    "withdrawals_list",
    "withdrawals_get",
    "payment_channels_list",
    "refunds_list",
)


@dataclass(frozen=True)
class SignedWebhookFixture:
    """Immutable signed Paymos webhook test fixture with redacted ``repr``/``str``."""

    event_id: str
    event_type: str
    timestamp: int
    raw_body: bytes
    raw_body_text: str
    signature_header: str
    headers: Mapping[str, str]
    secret: str
    previous_secret: str | None
    payload: dict[str, Any]

    def __post_init__(self) -> None:
        if not isinstance(self.headers, MappingProxyType):
            object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def __repr__(self) -> str:
        safe_headers = {
            k: (REDACTED if k.lower() == WEBHOOK_SIGNATURE_HEADER.lower() else redact_secrets(v))
            for k, v in self.headers.items()
        }
        return (
            f"SignedWebhookFixture(event_id={self.event_id!r}, event_type={self.event_type!r}, "
            f"timestamp={self.timestamp!r}, signature_header='{REDACTED}', "
            f"secret={mask_key(self.secret)!r}, "
            f"previous_secret={mask_key(self.previous_secret) if self.previous_secret else None!r}, "
            f"headers={safe_headers!r})"
        )

    def __str__(self) -> str:
        return repr(self)


@dataclass(frozen=True)
class SignedApiRequestFixture:
    """Immutable signed Paymos Merchant API v1 request fixture with redacted ``repr``/``str``."""

    base_url: str
    method: str
    path: str
    query: str
    url: str
    body: str
    timestamp: int
    api_key: str
    api_secret: str
    role: KeyRole
    environment: KeyEnvironment
    signature: str
    authorization: str
    body_hash: str
    string_to_sign: str
    headers: Mapping[str, str]
    signed: SignedRequest

    def __post_init__(self) -> None:
        if not isinstance(self.headers, MappingProxyType):
            object.__setattr__(self, "headers", MappingProxyType(dict(self.headers)))

    def __repr__(self) -> str:
        return (
            f"SignedApiRequestFixture(base_url={self.base_url!r}, method={self.method!r}, "
            f"path={self.path!r}, query={self.query!r}, timestamp={self.timestamp!r}, "
            f"api_key={mask_key(self.api_key)!r}, api_secret='{REDACTED}', "
            f"role={self.role.value!r}, environment={self.environment.value!r}, "
            f"authorization='{AUTHORIZATION_SCHEME_PREFIX}{REDACTED}')"
        )

    def __str__(self) -> str:
        return repr(self)


def _require_strict_bool(name: str, value: Any) -> bool:
    if value is not True and value is not False:
        raise ValueError(f"{name} must be a strict bool (True or False).")
    return value


def _require_strict_int(name: str, value: Any, *, min_value: int, max_value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer (bool is not accepted).")
    if not (min_value <= value <= max_value):
        raise ValueError(f"{name} must be between {min_value} and {max_value}.")
    return value


class PaymosProvider(BaseProvider):
    """Faker community provider for realistic, deterministic Paymos Merchant API v1 test fixtures."""

    def _rand_choice(self, seq: tuple[Any, ...]) -> Any:
        return self.generator.random.choice(seq)

    def _rand_int(self, lo: int, hi: int) -> int:
        return self.generator.random.randint(lo, hi)

    def _rand_chars(self, alphabet: str, count: int) -> str:
        rng = self.generator.random
        return "".join(rng.choice(alphabet) for _ in range(count))

    def _rand_timestamp(self) -> int:
        return self._rand_int(_MIN_DEFAULT_TS, _MAX_DEFAULT_TS)

    def _network_address(self, network: str) -> str:
        """Generate a deterministic syntactically realistic synthetic address for ``network``."""
        if network == "TON":
            if self._rand_int(0, 1) == 0:
                return f"0:{self._rand_chars(_LOWER_HEX_CHARS, 64)}"
            prefix = self._rand_choice(("UQ", "EQ"))
            return f"{prefix}{self._rand_chars(_TON_B64URL_CHARS, 46)}"
        if network == "TRC20":
            return f"T{self._rand_chars(_BASE58_CHARS, 33)}"
        if network == "SOL":
            return self._rand_chars(_BASE58_CHARS, 44)
        if network == "NEAR":
            return f"{self._rand_chars(_NEAR_LABEL_CHARS, 10)}.near"
        if network == "SUI":
            return f"0x{self._rand_chars(_LOWER_HEX_CHARS, 64)}"
        # EVM networks: ERC20, BEP20, POLYGON, ARBITRUM, OPTIMISM, BASE, AVAX, PLASMA
        return f"0x{self._rand_chars(_LOWER_HEX_CHARS, 40)}"

    def _synthetic_webhook_secret(self) -> str:
        return f"whsec_test_{self._rand_chars(_ALNUM_CHARS, 24)}"

    def _synthetic_api_credentials(
        self,
        *,
        role: KeyRole,
        environment: KeyEnvironment,
    ) -> tuple[str, str]:
        env_slug = "test" if environment is KeyEnvironment.SANDBOX else "live"
        key_prefix = "pk" if role is KeyRole.PAYMENT else "rk"
        api_key = f"{key_prefix}_{env_slug}_{self._rand_chars(_ALNUM_CHARS, 16)}"
        api_secret = f"sk_{env_slug}_{self._rand_chars(_ALNUM_CHARS, 16)}"
        return api_key, api_secret

    # ------------------------------------------------------------------
    # Public Faker provider methods
    # ------------------------------------------------------------------

    def paymos_stablecoin(self) -> str:
        """Return one of Paymos's exact 4 stablecoins (``USDT``, ``USDC``, ``USD1``, ``DAI``; 2dp)."""
        return str(self._rand_choice(STABLECOINS))

    def paymos_gold_asset(self) -> str:
        """Return Paymos's gold-backed asset (``XAUT``; 6dp; strictly separate from stablecoins)."""
        return str(self._rand_choice(GOLD_BACKED_ASSETS))

    def paymos_crypto_asset(self) -> str:
        """Return one of all 5 supported Paymos crypto assets (4 stablecoins + gold-backed ``XAUT``)."""
        return str(self._rand_choice(CRYPTO_CURRENCIES))

    def paymos_fiat_currency(self, minor_units: int | None = None) -> str:
        """Return one of Paymos's exact 45 ISO 4217 fiat invoicing currencies.

        Optional ``minor_units`` filters by exact decimal precision:
        - ``0``: ``JPY``, ``KRW``, ``VND``, ``CLP``
        - ``3``: ``BHD``, ``KWD``
        - ``2``: exact 39 remaining currencies
        """
        if minor_units is None:
            return str(self._rand_choice(FIAT_CURRENCIES))
        if isinstance(minor_units, bool) or not isinstance(minor_units, int):
            raise ValueError("minor_units must be an integer (0, 2, or 3) or None.")
        bucket = _FIAT_BY_MINOR_UNITS.get(minor_units)
        if bucket is None:
            raise ValueError("minor_units for Paymos fiat currencies must be 0, 2, or 3.")
        return str(self._rand_choice(bucket))

    def paymos_network(self, scope: str = "deposit") -> str:
        """Return a canonical Paymos mainnet network for ``scope``.

        Supported scopes:
        - ``"deposit"``: all 13 mainnet invoice deposit networks
        - ``"withdrawal"``: 11 withdrawal networks (strictly excluding ``NEAR`` and ``SUI``)
        - ``"payment_channel"``: 11 Payment Channel networks (strictly excluding ``NEAR`` and ``SUI``)
        - ``"deposit_only"``: 2 deposit-only networks (``NEAR``, ``SUI``)
        """
        if not isinstance(scope, str) or scope not in _NETWORKS_BY_SCOPE:
            raise ValueError(
                "scope must be one of 'deposit', 'withdrawal', 'payment_channel', or 'deposit_only'."
            )
        return str(self._rand_choice(_NETWORKS_BY_SCOPE[scope]))

    def paymos_amount(
        self,
        currency: str | None = None,
        *,
        min_minor: int = 1,
        max_minor: int = 100_000_00,
    ) -> str:
        """Return a canonical fixed-decimal Paymos amount string using exact minor-unit scaling (zero floats)."""
        lo = _require_strict_int("min_minor", min_minor, min_value=0, max_value=_MAX_MINOR_AMOUNT)
        hi = _require_strict_int("max_minor", max_minor, min_value=lo, max_value=_MAX_MINOR_AMOUNT)
        if currency is None:
            resolved_currency = str(self._rand_choice(SUPPORTED_CURRENCIES))
        elif is_supported_currency(currency):
            resolved_currency = currency
        else:
            raise ValueError(f"Unsupported Paymos currency: {currency!r}")
        minor_value = self._rand_int(lo, hi)
        return format_minor_amount(minor_value, resolved_currency)

    def paymos_resource_id(self, prefix: str = "inv_") -> str:
        """Return a valid deterministic Paymos resource ID (1..128 ASCII) rejecting credential prefixes."""
        if not isinstance(prefix, str):
            raise ValueError("prefix must be a string.")
        if contains_control_char(prefix) or contains_lone_surrogate(prefix):
            raise ValueError("prefix must be printable ASCII without control characters.")
        if prefix != "":
            if not _RESOURCE_PREFIX_RE.fullmatch(prefix):
                raise ValueError(
                    "prefix must be empty or 1..120 ASCII characters matching [A-Za-z0-9][A-Za-z0-9_-]*."
                )
            if contains_anchored_secret_prefix(prefix) or contains_anchored_secret_prefix(
                f"{prefix}_probe"
            ):
                raise ValueError(
                    "prefix must not use Paymos credential prefixes (pk_, rk_, sk_, rs_, whsec_, wgt_)."
                )
        suffix_len = min(22, 128 - len(prefix))
        candidate = f"{prefix}{self._rand_chars(_BASE58_CHARS, suffix_len)}"
        return validate_resource_id(candidate)

    def paymos_checkout_url(
        self,
        host: str | None = None,
        invoice_id: str | None = None,
    ) -> str:
        """Return a strictly allowlisted Paymos Hosted Checkout URL.

        Permits ONLY ``https://checkout.paymos.io/invoice/{id}`` and ``https://pay.paymos.io/i/{id}``.
        """
        if host is None:
            resolved_host = str(self._rand_choice(CHECKOUT_HOSTS))
        elif isinstance(host, str) and host in CHECKOUT_HOSTS:
            resolved_host = host
        else:
            raise ValueError(
                "host must be 'checkout.paymos.io', 'pay.paymos.io', or None."
            )

        if invoice_id is None:
            resolved_id = self.paymos_resource_id("inv_")
        else:
            resolved_id = validate_invoice_id(invoice_id)

        url = build_hosted_checkout_url(resolved_id, short=(resolved_host == "pay.paymos.io"))
        return validate_checkout_url(url)

    def paymos_invoice_status(self, *, terminal: bool | None = None) -> str:
        """Return one of the exact 9 wire Paymos ``InvoiceStatus`` values."""
        if terminal is None:
            return str(self._rand_choice(INVOICE_STATUSES))
        is_term = _require_strict_bool("terminal", terminal)
        pool = TERMINAL_INVOICE_STATUSES if is_term else OPEN_INVOICE_STATUSES
        return str(self._rand_choice(pool))

    def paymos_invoice_lifecycle(self, *, final_status: str | None = None) -> list[str]:
        """Return a deterministic, strictly monotonic Paymos invoice status transition chain."""
        if final_status is None:
            resolved_final = str(self._rand_choice(TERMINAL_INVOICE_STATUSES))
        else:
            raw_val = final_status.value if isinstance(final_status, InvoiceStatus) else final_status
            if not is_invoice_status(raw_val):
                raise ValueError(f"Unsupported Paymos invoice status: {final_status!r}")
            resolved_final = str(raw_val)

        chain = list(self._rand_choice(_LIFECYCLE_CHAINS[resolved_final]))
        for idx in range(len(chain) - 1):
            if not can_transition_invoice_status(chain[idx], chain[idx + 1]):
                raise RuntimeError("Generated invoice lifecycle violated monotonic transition order.")
        return chain

    def paymos_webhook_event_type(self) -> str:
        """Return one of the exact 18 canonical Paymos webhook event types."""
        return str(self._rand_choice(WEBHOOK_EVENTS))

    def paymos_webhook_event(
        self,
        event_type: str | None = None,
        *,
        is_test: bool = True,
        occurred_at: int | None = None,
    ) -> dict[str, Any]:
        """Return a valid canonical Paymos webhook event envelope matching RFC 8259 JSON schema."""
        test_flag = _require_strict_bool("is_test", is_test)
        if event_type is None:
            resolved_type = self.paymos_webhook_event_type()
        elif is_webhook_event(event_type):
            resolved_type = event_type
        else:
            raise ValueError(f"Unsupported Paymos webhook event_type: {event_type!r}")

        if occurred_at is None:
            resolved_ts = self._rand_timestamp()
        else:
            resolved_ts = _require_strict_int(
                "occurred_at", occurred_at, min_value=1, max_value=MAX_UNIX_TIMESTAMP
            )

        event_id = self.paymos_resource_id("evt_")

        if resolved_type.startswith("invoice."):
            if resolved_type == "invoice.paid_late":
                status = str(self._rand_choice(("expired", "underpaid")))
            else:
                status = _INVOICE_EVENT_TO_STATUS[resolved_type]
            network = self.paymos_network("deposit")
            asset = self.paymos_crypto_asset()
            expected_amt = self.paymos_amount(asset, min_minor=100, max_minor=500_000)
            address = self._network_address(network)
            order_id = self.paymos_resource_id("ord_") if self._rand_int(0, 1) == 1 else None
            data: dict[str, Any] = {
                "invoice_id": self.paymos_resource_id("inv_"),
                "project_id": self.paymos_resource_id("prj_"),
                "status": status,
                "is_final": True if resolved_type == "invoice.paid_late" else is_terminal_invoice_status(status),
                "is_test": test_flag,
                "external_order_id": order_id,
                "payment": {
                    "network": network,
                    "currency": asset,
                    "address": address,
                    "expected": expected_amt,
                },
            }
            if resolved_type == "invoice.paid_late":
                data["paid_late_at"] = resolved_ts
        elif resolved_type.startswith("payment_channel.deposit."):
            status = _CHANNEL_EVENT_TO_STATUS[resolved_type]
            network = self.paymos_network("payment_channel")
            asset = self.paymos_crypto_asset()
            gross_amt = self.paymos_amount(asset, min_minor=100, max_minor=500_000)
            tx_hash = (
                f"0x{self._rand_chars(_LOWER_HEX_CHARS, 64)}"
                if status == "confirmed"
                else None
            )
            data = {
                "id": self.paymos_resource_id("pcd_"),
                "payment_channel_id": self.paymos_resource_id("pch_"),
                "status": status,
                "is_test": test_flag,
                "network": network,
                "currency": asset,
                "gross": gross_amt,
                "source_address": self._network_address(network),
                "destination_address": self._network_address(network),
                "tx_hash": tx_hash,
            }
        else:
            status = _WITHDRAWAL_EVENT_TO_STATUS[resolved_type]
            network = self.paymos_network("withdrawal")
            asset = self.paymos_crypto_asset()
            amount = self.paymos_amount(asset, min_minor=100, max_minor=500_000)
            completed_at = resolved_ts if status == "completed" else None
            order_id = self.paymos_resource_id("ord_") if self._rand_int(0, 1) == 1 else None
            data = {
                "withdrawal_id": self.paymos_resource_id("wdr_"),
                "project_id": self.paymos_resource_id("prj_"),
                "status": status,
                "is_final": status in ("completed", "failed", "cancelled"),
                "is_test": test_flag,
                "network": network,
                "currency": asset,
                "amount": amount,
                "destination_address": self._network_address(network),
                "external_order_id": order_id,
                "created_at": resolved_ts,
                "completed_at": completed_at,
            }

        envelope: dict[str, Any] = {
            "event_id": event_id,
            "event_type": resolved_type,
            "version": 1,
            "occurred_at": resolved_ts,
            "data": data,
        }
        validate_webhook_envelope(envelope, require_known_event_type=True)
        return envelope

    def paymos_signed_webhook(
        self,
        event_type: str | None = None,
        *,
        secret: str | None = None,
        previous_secret: str | None = None,
        timestamp: int | None = None,
        is_test: bool = True,
    ) -> SignedWebhookFixture:
        """Return a canonical signed Paymos webhook fixture with valid ``X-Webhook-Signature``."""
        test_flag = _require_strict_bool("is_test", is_test)
        if timestamp is None:
            resolved_ts = self._rand_timestamp()
        else:
            resolved_ts = _require_strict_int(
                "timestamp", timestamp, min_value=1, max_value=MAX_UNIX_TIMESTAMP
            )

        if secret is None:
            resolved_secret = self._synthetic_webhook_secret()
        else:
            resolved_secret = validate_webhook_secret(secret)

        if previous_secret is None:
            resolved_prev: str | None = None
        else:
            resolved_prev = validate_webhook_secret(previous_secret)

        payload = self.paymos_webhook_event(
            event_type,
            is_test=test_flag,
            occurred_at=resolved_ts,
        )
        raw_body_text = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        raw_body = raw_body_text.encode("utf-8")
        sig_header = build_webhook_signature_header(
            resolved_secret,
            resolved_ts,
            raw_body,
            secondary_secret=resolved_prev,
        )
        headers = MappingProxyType(
            {
                "Content-Type": "application/json; charset=utf-8",
                WEBHOOK_SIGNATURE_HEADER: sig_header,
            }
        )
        return SignedWebhookFixture(
            event_id=payload["event_id"],
            event_type=payload["event_type"],
            timestamp=resolved_ts,
            raw_body=raw_body,
            raw_body_text=raw_body_text,
            signature_header=sig_header,
            headers=headers,
            secret=resolved_secret,
            previous_secret=resolved_prev,
            payload=payload,
        )

    def paymos_problem_details(
        self,
        status: int | None = None,
        *,
        as_json: bool = False,
    ) -> dict[str, Any] | str:
        """Return a valid RFC 9457 ``ProblemDetails`` dict (or JSON string when ``as_json=True``)."""
        emit_json = _require_strict_bool("as_json", as_json)
        if status is None:
            resolved_status = int(self._rand_choice(_PROBLEM_STATUS_CHOICES))
        else:
            resolved_status = _require_strict_int("status", status, min_value=400, max_value=599)

        codes = _PROBLEM_CODES_BY_STATUS.get(resolved_status)
        code = str(self._rand_choice(codes)) if codes else default_code_for_status(resolved_status)
        detail = _PROBLEM_DETAILS_BY_STATUS.get(
            resolved_status,
            f"Paymos API returned HTTP {resolved_status}.",
        )
        trace_id = self.paymos_resource_id("trc_")

        field_name: str | None = None
        field_errors: tuple[FieldError, ...] = ()
        if resolved_status == 409:
            field_name = "client_request_id"
        elif resolved_status in (400, 422):
            err_code, err_msg = self._rand_choice(_SAFE_FIELD_ERROR_SPECS)
            err_field = str(self._rand_choice(_SAFE_FIELD_NAMES))
            field_errors = (FieldError(code=err_code, field=err_field, message=err_msg),)

        problem = build_problem_details(
            resolved_status,
            code,
            detail,
            field=field_name,
            trace_id=trace_id,
            errors=field_errors,
        )
        return problem.to_json() if emit_json else problem.to_dict()

    def _build_route_fixture_parts(
        self,
        path: str | None,
        *,
        sandbox: bool,
    ) -> tuple[str, str, str, str, KeyRole]:
        if path is None:
            kind = str(self._rand_choice(_DEFAULT_ROUTE_KINDS))
            if kind == "balances_get":
                return "GET", "/v1/balances", "", "", KeyRole.PAYOUT
            if kind == "invoices_post":
                currency = self.paymos_fiat_currency()
                amount = self.paymos_amount(currency, min_minor=100, max_minor=250_000)
                body = json.dumps(
                    {
                        "project_id": self.paymos_resource_id("prj_"),
                        "amount": amount,
                        "currency": currency,
                        "external_order_id": self.paymos_resource_id("ord_"),
                    },
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                return "POST", "/v1/invoices", "", body, KeyRole.PAYMENT
            if kind == "invoices_list":
                status = self.paymos_invoice_status()
                return "GET", "/v1/invoices", f"?limit=20&status={status}", "", KeyRole.PAYMENT
            if kind == "invoices_get":
                inv_id = self.paymos_resource_id("inv_")
                return "GET", f"/v1/invoices/{inv_id}", "", "", KeyRole.PAYMENT
            if kind == "invoices_cancel":
                inv_id = self.paymos_resource_id("inv_")
                return "POST", f"/v1/invoices/{inv_id}/cancel", "", "", KeyRole.PAYMENT
            if kind == "withdrawals_list":
                return "GET", "/v1/withdrawals", "?limit=20", "", KeyRole.PAYOUT
            if kind == "withdrawals_get":
                wdr_id = self.paymos_resource_id("wdr_")
                return "GET", f"/v1/withdrawals/{wdr_id}", "", "", KeyRole.PAYOUT
            if kind == "payment_channels_list":
                return "GET", "/v1/payment-channels", "?limit=20", "", KeyRole.PAYMENT
            return "GET", "/v1/refunds", "?limit=20", "", KeyRole.PAYMENT

        clean_path = validate_api_path(path)
        if is_unsigned_route(clean_path):
            raise ValueError(
                "Unsigned endpoints (/v1/time) must not be used with paymos_signed_api_request."
            )

        matched_spec: tuple[KeyRole, bool, str] | None = None
        for pattern, role, is_sandbox_route, kind in _CANONICAL_SIGNED_ROUTES:
            if pattern.fullmatch(clean_path):
                matched_spec = (role, is_sandbox_route, kind)
                break

        if matched_spec is None:
            raise ValueError(
                f"Path {clean_path!r} is not a canonical signed Paymos Merchant API v1 route."
            )

        role, is_sandbox_route, kind = matched_spec
        if is_sandbox_route and not sandbox:
            raise ValueError(
                f"Sandbox simulation route {clean_path!r} requires sandbox=True."
            )

        if kind == "post_empty":
            return "POST", clean_path, "", "", role
        if kind == "invoices_collection":
            currency = self.paymos_fiat_currency()
            amount = self.paymos_amount(currency, min_minor=100, max_minor=250_000)
            body = json.dumps(
                {
                    "project_id": self.paymos_resource_id("prj_"),
                    "amount": amount,
                    "currency": currency,
                    "external_order_id": self.paymos_resource_id("ord_"),
                },
                separators=(",", ":"),
                ensure_ascii=False,
            )
            return "POST", clean_path, "", body, role
        if kind == "withdrawals_collection":
            network = self.paymos_network("withdrawal")
            asset = self.paymos_crypto_asset()
            amount = self.paymos_amount(asset, min_minor=100, max_minor=250_000)
            body = json.dumps(
                {
                    "amount": amount,
                    "currency": asset,
                    "network": network,
                    "destination_address": self._network_address(network),
                    "external_order_id": self.paymos_resource_id("ord_"),
                },
                separators=(",", ":"),
                ensure_ascii=False,
            )
            return "POST", clean_path, "", body, role
        if kind == "channels_collection":
            network = self.paymos_network("payment_channel")
            body = json.dumps(
                {
                    "project_id": self.paymos_resource_id("prj_"),
                    "network": network,
                    "external_customer_id": self.paymos_resource_id("cus_"),
                },
                separators=(",", ":"),
                ensure_ascii=False,
            )
            return "POST", clean_path, "", body, role
        if kind == "refunds_collection":
            mode = str(self._rand_choice(REFUND_MODES))
            body = json.dumps(
                {
                    "invoice_id": self.paymos_resource_id("inv_"),
                    "mode": mode,
                    "external_order_id": self.paymos_resource_id("ord_"),
                },
                separators=(",", ":"),
                ensure_ascii=False,
            )
            return "POST", clean_path, "", body, role
        if kind == "simulate_invoice":
            body = json.dumps({"status": "paid"}, separators=(",", ":"), ensure_ascii=False)
            return "POST", clean_path, "", body, role
        if kind == "simulate_withdrawal":
            body = json.dumps({"status": "completed"}, separators=(",", ":"), ensure_ascii=False)
            return "POST", clean_path, "", body, role
        if kind == "simulate_refund":
            body = json.dumps({"status": "completed"}, separators=(",", ":"), ensure_ascii=False)
            return "POST", clean_path, "", body, role
        if kind == "simulate_deposit":
            asset = self.paymos_crypto_asset()
            amount = self.paymos_amount(asset, min_minor=100, max_minor=50_000)
            body = json.dumps(
                {"currency": asset, "amount": amount},
                separators=(",", ":"),
                ensure_ascii=False,
            )
            return "POST", clean_path, "", body, role
        return "GET", clean_path, "", "", role

    def paymos_signed_api_request(
        self,
        path: str | None = None,
        *,
        sandbox: bool = True,
        timestamp: int | None = None,
    ) -> SignedApiRequestFixture:
        """Return a canonical signed Paymos Merchant API v1 request targeting ``https://api.paymos.io``.

        Targets ONLY real canonical Paymos routes (e.g. ``/v1/balances``, ``/v1/invoices``,
        ``/v1/invoices/{id}``, ``/v1/withdrawals``, ``/v1/sandbox/invoices/{id}/simulate-payment``)
        with matching Payment (``pk_*``) or Payout (``rk_*``) + ``sk_*`` key roles.
        """
        is_sandbox = _require_strict_bool("sandbox", sandbox)
        if timestamp is None:
            resolved_ts = self._rand_timestamp()
        else:
            resolved_ts = _require_strict_int(
                "timestamp", timestamp, min_value=1, max_value=MAX_UNIX_TIMESTAMP
            )

        method, clean_path, query, body, role = self._build_route_fixture_parts(
            path, sandbox=is_sandbox
        )
        env = KeyEnvironment.SANDBOX if is_sandbox else KeyEnvironment.LIVE
        api_key, api_secret = self._synthetic_api_credentials(role=role, environment=env)

        signed = sign_request(
            api_key,
            api_secret,
            resolved_ts,
            method,
            clean_path,
            query=query,
            body=body,
            base_url=API_BASE_URL,
        )
        full_headers: dict[str, str] = dict(signed.headers)
        full_headers["User-Agent"] = USER_AGENT
        if body:
            full_headers["Content-Type"] = "application/json"

        return SignedApiRequestFixture(
            base_url=API_BASE_URL,
            method=method,
            path=clean_path,
            query=query,
            url=f"{API_BASE_URL}{clean_path}{query}",
            body=body,
            timestamp=resolved_ts,
            api_key=api_key,
            api_secret=api_secret,
            role=role,
            environment=env,
            signature=signed.signature,
            authorization=signed.authorization,
            body_hash=signed.body_hash,
            string_to_sign=signed.string_to_sign,
            headers=MappingProxyType(full_headers),
            signed=signed,
        )


# Standard joke2k/faker community provider module-level alias.
Provider = PaymosProvider
