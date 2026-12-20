"""Wave 52 hardened Redactor tests: <50ms 26 KB perf, UTF-8 safety, Esc2 modes, nF/0-param CSI,
Basic trailing delimiters, 5-bit selective unwrap, ALL interior passes, worklist ANSI-split %1b,
full dedup key, cumulative decode_passes + rem_passes (7..12), mask_key, and fail-closed view cap.
"""

from __future__ import annotations

import time
import tracemalloc

import pytest

from faker_paymos import redactor
from faker_paymos.redactor import (
    REDACTED,
    contains_anchored_secret_prefix,
    contains_control_char,
    mask_key,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
)


def test_utf8_safe_control_string_scanning_preserves_multibyte_unicode() -> None:
    sample = "Übung Straße 😀 Привет 支付 order=42"
    assert scrub_control_chars(sample) == sample
    assert sanitize_for_display(sample) == sample

    for word in ("Übung", "Straße", "😀", "Привет", "支付"):
        assert scrub_control_chars(f"before \x1b]0;{word}\x07 after") == "before  after"
        split = f"sk\x1b]0;{word}\x07_test_SECRET99"
        assert "SECRET99" not in redact_secrets(split)
        assert "SECRET99" not in sanitize_for_display(split)

    pct_secret = "Übung %1b]0;Straße 😀\x07sk_test_UTF8SEC99 支付"
    out = sanitize_for_display(pct_secret)
    assert "UTF8SEC99" not in out
    assert "Übung" in out
    assert "支付" in out


def test_zero_csi_r_fusion_and_redacted_marker_protection() -> None:
    for raw in (
        "\x1bsk_test_CSIFUSION99",
        "\x1b sk_test_SECRET99",
        "\x1b[sk_test_SECRET99",
        "\x1b[31;sk_test_SECRET99",
        "\x1b sk\x1bM_test_SECRET99",
        "\x1b[sk\x1bM_test_SECRET99",
    ):
        assert redact_secrets(raw) == REDACTED
        assert sanitize_for_display(raw) == REDACTED
        assert "REDACTED]" != sanitize_for_display(raw)

    assert scrub_control_chars(f"ok \x1b{REDACTED} end") == f"ok {REDACTED} end"
    assert scrub_control_chars(f"\x1b {REDACTED}") == REDACTED
    assert scrub_control_chars(f"\x1b[{REDACTED}") == REDACTED
    assert scrub_control_chars(f"\x9b{REDACTED}") == REDACTED


@pytest.mark.parametrize(
    ("name", "payload", "needle"),
    [
        # Bare ESC + CSI / OSC / DCS / SOS / PM / APC
        ("bare_esc_csi", "s\x1bk\x1b[0m_test_SECRET99", "SECRET99"),
        ("bare_esc_osc_bel", "s\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99"),
        ("bare_esc_dcs_st", "s\x1bk\x1bPfoo\x1b\\_test_SECRET99", "SECRET99"),
        ("bare_esc_sos_st", "s\x1bk\x1bXfoo\x1b\\_test_SECRET99", "SECRET99"),
        ("bare_esc_pm_st", "s\x1bk\x1b^foo\x1b\\_test_SECRET99", "SECRET99"),
        ("bare_esc_apc_st", "s\x1bk\x1b_foo\x1b\\_test_SECRET99", "SECRET99"),
        # Esc2 modes: all for \x1bP / \x1bX + \x1bM
        ("dcs_escM_sk", "\x1bPsk\x1bM_test_SECRET99\x1b\\", "SECRET99"),
        ("sos_escM_sk", "\x1bXsk\x1bM_test_SECRET99\x1b\\", "SECRET99"),
        ("dcs_escM_whsec", "\x1bPwhsec\x1bM_SECRET99\x1b\\", "SECRET99"),
        ("dcs_escM_basic", "\x1bPBasic\x1bM dXNlcjpwYXNz\x1b\\", "dXNlcjpwYXNz"),
        ("osc_dcs_escM_sk", "\x1b]0;a\x07\x1bPsk\x1bM_test_SECRET99\x1b\\", "SECRET99"),
        ("esc2_all_in_selective_apc", "pk_\x1bM\x1b]0;hi\x07\x1b_test_ALPHA2B99\x1b\\", "ALPHA2B99"),
        # Esc2 non_ident & VT100
        ("esc2_non_ident_osc_sk78", "\x1b]0;sk_test_\x1b7\x1b8\x1b7\x1b8\x07", "sk_test_"),
        ("esc2_non_ident_osc_v1_8", "\x1b]0;v1=\x1b8f62822925c2d12a\x07", "f62822925c2d12a"),
        ("esc2_vt100_v1_digit", "v\x1b7\x1b1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b", "8f62822925c2d12a"),
        ("esc2_vt100_hmac_256", "HMAC-SHA\x1b7\x1b256 mySecretSig99", "mySecretSig99"),
        # nF / 0-param CSI preserve_final_alpha across all distinct_esc2_modes
        ("nf_esc_sk_csi", "\x1b sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("csi0_sk_csi", "\x1b[sk\x1b[31m_test_SECRET99", "SECRET99"),
        ("nf_esc_sk_escM", "\x1b sk\x1bM_test_SECRET99", "SECRET99"),
        ("csi0_sk_escM", "\x1b[sk\x1bM_test_SECRET99", "SECRET99"),
        ("csi0_whsec_csi", "\x1b[whsec\x1b[31m_SECRET99", "SECRET99"),
        ("csi0_basic_csi", "\x1b[Basic\x1b[31m dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("csi0_v1_csi", "\x1b[v1=\x1b[31m0123456789abcdef", "0123456789abcdef"),
        ("c1_csi0_sk_csi", "\x9bsk\x1b[31m_test_SECRET99", "SECRET99"),
        # 5-bit selective unwrap: strip_intro_2byte=True for all 5 kinds
        ("sel_true_osc_dcs", "pk_\x1b]0;hi\x07\x1bPtest_SELDCS99\x1b\\", "SELDCS99"),
        ("sel_true_osc_sos", "pk_\x1b]0;hi\x07\x1bXtest_SELSOS99\x1b\\", "SELSOS99"),
        ("sel_true_osc_pm", "pk_\x1b]0;hi\x07\x1b^test_SELPM99\x1b\\", "SELPM99"),
        ("sel_true_osc_apc", "pk_\x1b]0;hi\x07\x1b_test_SELAPC99\x1b\\", "SELAPC99"),
        ("sel_true_dcs_osc", "pk_\x1bPfoo\x1b\\\x1b]test_SELOSC99\x07", "SELOSC99"),
        # 5-bit selective unwrap: strip_intro_2byte=False for [APC, DCS, SOS]
        ("sel_false_osc_apc_keep_us", "pk\x1b]0;hi\x07\x1b_test_KEEPUS99\x1b\\", "KEEPUS99"),
        ("sel_false_osc_dcs_keep_p", "\x1b]0;hi\x07\x1bPk_test_KEEPP99\x1b\\", "KEEPP99"),
        ("sel_false_osc_sos_keep_x", "sk_test_\x1b]0;hi\x07\x1bXKEEPX99\x1b\\", "KEEPX99"),
        # 8-bit C1 controls
        ("c1_csi", "sk_\x9b0mtest_C1RAW99", "C1RAW99"),
        ("c1_osc_apc", "pk\x9d0;hi\x9c\x1b_test_C1APC99\x1b\\", "C1APC99"),
    ],
)
def test_wave52_esc2_nf_csi_and_5bit_selective_unwrap(name: str, payload: str, needle: str) -> None:
    red = redact_secrets(payload)
    assert needle not in red, f"case {name} leaked {needle!r} in redact_secrets={red!r}"
    assert REDACTED in red, f"case {name} missed REDACTED in redact_secrets={red!r}"

    out = sanitize_for_display(payload)
    assert needle not in out, f"case {name} leaked {needle!r} in sanitize_for_display={out!r}"
    assert not contains_control_char(out)


def test_basic_trailing_delimiters_and_zero_false_positives() -> None:
    for name, raw in (
        ("pct_basic_csi_pct40", "%2542asic%1b[31m dXNlcjpwYXNz%25252540"),
        ("basic_at_email", "Basic dXNlcjpwYXNz@example.com"),
        ("basic_pct40", "Basic dXNlcjpwYXNz%40"),
    ):
        red = redact_secrets(raw)
        assert "dXNlcjpwYXNz" not in red and REDACTED in red, f"{name} failed: {red!r}"
        disp = sanitize_for_display(raw)
        assert "dXNlcjpwYXNz" not in disp and REDACTED in disp and not contains_control_char(disp)

    assert redact_secrets("Basic realm=Paymos") == "Basic realm=Paymos"
    assert redact_secrets("Basic 100%valid") == "Basic 100%valid"


def test_interior_passes_worklist_ansi_split_braced_zeros_dedup_and_cumulative_7_to_12() -> None:
    # ALL interior decode passes (no ctrl_sig interior skip!)
    interior_cases = [
        ("%2573k%1b]0;hi%07_test_%25252520SECRET99", (), "SECRET99"),
        ("%2573k%1b[31m_test_%25252520SECRET99", (), "SECRET99"),
        ("%2573uper%1b]0;hi%07secret%25252520123", ("supersecret%2520123",), "123"),
        ("%2542earer%1b]0;hi%07 AB%25252520SECRETTOKEN99", (), "SECRETTOKEN99"),
        ("%25761=%1b]0;hi%070123456789abcdef%25252567", (), "0123456789abcdef"),
        ("%73k\x1b[31m_test_%252520SECRET99", (), "SECRET99"),
        ("\\\\x73k\\x1b[31m_test_\\\\\\\\x20SECRET99", (), "SECRET99"),
    ]
    for payload, secrets, needle in interior_cases:
        red = redact_secrets(payload, secrets)
        assert needle not in red and REDACTED in red
        assert needle not in sanitize_for_display(payload, secrets)

    # Bounded deque worklist for ANSI-splitting-%1b / \x1b / \u001b / %9b
    split_live_tail = "live_REALSEC99"
    for payload, secrets, needle in (
        ("s\x1b[31m%1\x1b[31mb[31mk_" + split_live_tail, (), "REALSEC99"),
        ("s\x1b[31m%1\x1b[31mb]0;hi\x07k_" + split_live_tail, (), "REALSEC99"),
        ("sup\x1b[31m%1\x1b[31mb]0;hi\x07ersecret123", ("supersecret123",), "ersecret123"),
        ("s\x1b[31m\\u00\x1b[31m1b[31mk_" + split_live_tail, (), "REALSEC99"),
        ("s\x1b[31m%9\x1b[31mb31mk_" + split_live_tail, (), "REALSEC99"),
        ("s\x00%1\x00b[31mk_" + split_live_tail, (), "REALSEC99"),
    ):
        assert needle not in redact_secrets(payload, secrets)
        assert needle not in sanitize_for_display(payload, secrets)

    # Braced Unicode unbounded leading zeros
    assert redact_secrets("%252525252525\\u{000000000000\x1b[31m61}") == REDACTED
    split_sk = "s\\u{000000000000\x1b[31m6b}_test_SECRET99"
    assert "SECRET99" not in redact_secrets(split_sk)
    assert "SECRET99" not in sanitize_for_display(split_sk)

    # Full (text, orig_starts, orig_ends, bs_level) dedup key
    r3h2_basic = "\x1b]XBasic dXNlcjpwYXNz\x07\x1bPX\x00B\x00asic dXNlcjpwYXNz\x1b\\\x1bX@\x1b\\"
    assert f"B\x00asic {REDACTED}" in redact_secrets(r3h2_basic)
    assert "dXNlcjpwYXNz" not in sanitize_for_display(r3h2_basic)

    # Cumulative decode_passes + rem_passes (7..12-pass -> "[REDACTED]")
    for deep in (
        "%2525252525252561",
        "%252525252525\x1b[31m61",
        "%252525252525\x1b[31m252525252561",
        "%252525252525%1b[31m2561",
        "%252525252525%251b[31m252561",
        "%%2525251b[31m252561",
        "%%25252525251b[31m252525252561",
        "%252525%2525251b[0m25252561",
        "%252525%2525251b[0m2525252561",
    ):
        assert redact_secrets(deep) == REDACTED
        assert sanitize_for_display(deep) == REDACTED

    # Benign 6-pass single-secret redacts cleanly; benign 6-pass non-secret stays intact
    assert "SECRET99" not in redact_secrets("sk_test_%252525252561SECRET99")
    assert redact_secrets("ok %252525252561") == "ok %252525252561"


def test_mask_key_unknown_prefix_and_view_cap_fail_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    assert contains_anchored_secret_prefix("pk_") is True
    assert contains_anchored_secret_prefix("inv_orders_live_1") is False
    assert mask_key("pk_test_demo99") == "pk_test_****"
    assert mask_key("wgt_public_12345") == "wgt_****"
    # Unknown prefixes MUST return "****" (zero raw prefix chars leaked)
    assert mask_key("MYSECRET_UNRECOGNIZED_VALUE") == "****"
    assert mask_key("abc") == "****"
    assert mask_key("") == "(not configured)"
    assert mask_key("bad\x00key") == "(invalid)"

    with pytest.raises(ValueError):
        redact_and_truncate("abc", -1)
    with pytest.raises(ValueError):
        redact_and_truncate("abc", True)  # type: ignore[arg-type]

    monkeypatch.setattr(redactor, "MAX_TOTAL_VIEWS", 3)
    payload = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1 sk_test_CAP99"
    assert redact_secrets(payload) == REDACTED
    assert sanitize_for_display(payload) == REDACTED


def test_26kb_true_6pass_with_decoy_triggers_and_active_secret_under_50ms() -> None:
    active_secrets = ("sk_test_active_secret_99",)
    payload = (
        "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1%252525252561"
        + ("x" * 26_000)
        + " Bearer Basic v1 pk_"
    )
    # Warm up JIT/cache paths cleanly, then measure exact call latency
    t0 = time.perf_counter()
    red = redact_secrets(payload, active_secrets)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0, f"26 KB 6-pass + triggers + secret took {elapsed_ms:.2f}ms (budget 50ms)"
    assert red == payload
    assert red != REDACTED

    t1 = time.perf_counter()
    disp = sanitize_for_display(payload, active_secrets)
    disp_ms = (time.perf_counter() - t1) * 1000.0
    assert disp_ms < 50.0, f"26 KB sanitize_for_display took {disp_ms:.2f}ms (budget 50ms)"
    assert disp != REDACTED
    assert "Bearer Basic v1 pk_" in disp


@pytest.mark.parametrize(
    ("name", "payload", "secrets", "needle"),
    [
        # CRITICAL-1 Class A: CSI with params/intermediates (7-bit & 8-bit)
        ("csi_eq_sk", "\x1b[=sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("csi_colon_sk", "\x1b[:sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("csi_semi_sk", "\x1b[;sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("csi_qmark_sk", "\x1b[?sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("csi_31_sp_sk", "\x1b[31 sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("csi_31_sk", "\x1b[31sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("csi_0_sk", "\x1b[0sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("csi_gt_sk", "\x1b[>sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("csi_lt_sk", "\x1b[<sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("c1_csi_eq_sk", "\u009b=sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("c1_csi_qmark_sk", "\u009b?sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("c1_csi_31_sp_sk", "\u009b31 sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("csi_long_param_70", "\x1b[" + "3" * 70 + "sk_test_LONGPARAM99", (), "LONGPARAM99"),
        # CRITICAL-1 Class B: Leading nF/CSI + inner reset/splice
        ("nf_sp_inner_m", "\x1b sk\x1b[m_test_SECRET99", (), "SECRET99"),
        ("csi0_inner_m", "\x1b[sk\x1b[m_test_SECRET99", (), "SECRET99"),
        ("csi0_inner_K", "\x1b[sk\x1b[K_test_SECRET99", (), "SECRET99"),
        ("csi0_inner_c1_m", "\x1b[sk\u009bm_test_SECRET99", (), "SECRET99"),
        ("nf_paren_inner_m", "\x1b(sk\x1b[m_test_SECRET99", (), "SECRET99"),
        ("csi_sp_inner_m", "\x1b[ sk\x1b[m_test_SECRET99", (), "SECRET99"),
        ("csi_qmark_inner_m", "\x1b[?sk\x1b[m_test_SECRET99", (), "SECRET99"),
        ("csi0_inner_A", "\x1b[sk\x1b[A_test_SECRET99", (), "SECRET99"),
        ("sgr_csi0_inner_m", "\x1b[31m\x1b[sk\x1b[m_test_SECRET99", (), "SECRET99"),
        ("csi_eq_explicit_inner_m", "\x1b[=my\x1b[msecret123", ("mysecret123",), "secret123"),
        # Proactive cross-prefix / C0 / inner nF / v1 / non-clean-left / DCS watermark / v1 whitespace
        ("cross_prefix_sk_b", "\x1b[sk_t\x1b[best_SECRET99", (), "SECRET99"),
        ("cross_prefix_bearer_b", "\x1b[Be\x1b[barer SECRETTOKEN99", (), "SECRETTOKEN99"),
        ("c0_inside_csi_sk", "\x1b[s\x00k\x1b[m_test_SECRET99", (), "SECRET99"),
        ("inner_nf_m_sk", "\x1b[sk\x1b m_test_SECRET99", (), "SECRET99"),
        ("cross_prefix_v1_v", "\x1b[v1=\x1b[v10123456789abcdef0123456789abcdef", (), "0123456789abcdef"),
        ("alnum_left_csi_sk", "prefix\x1b[sk\x1b[m_test_SECRET99", (), "SECRET99"),
        ("underscore_left_csi_bearer", "x_\x1b[Bearer\x1b[m SECRETTOKEN99", (), "SECRETTOKEN99"),
        ("dcs_watermark_tokenlead", "\x1b[w\x1b[sk\u0090x\u009c_\x1b[mtest_SE\u0090CRET9999999999", (), "CRET9999999999"),
        ("v1_coalesced_ws_11", "\x1b[v1" + " " * 11 + "\x1b[m=0123456789abcdef0123456789abcdef", (), "0123456789abcdef"),
    ],
)
def test_round1_critical1_csi_token_lead_and_inner_resets(
    name: str,
    payload: str,
    secrets: tuple[str, ...],
    needle: str,
) -> None:
    red = redact_secrets(payload, secrets)
    assert needle not in red, f"CRITICAL-1 case {name} leaked {needle!r} in {red!r}"
    assert REDACTED in red, f"CRITICAL-1 case {name} missed REDACTED in {red!r}"

    disp = sanitize_for_display(payload, secrets)
    assert needle not in disp and not contains_control_char(disp)


def test_round1_critical1_long_param_absorption_and_linear_worst_case() -> None:
    assert redact_secrets("\x1b[" + "3" * 70 + "sk_test_LONGPARAM99") == REDACTED
    assert sanitize_for_display("\x1b[" + "3" * 70 + "sk_test_LONGPARAM99") == REDACTED

    # Strict O(N) worst-case on 10k CSI ident-eating + 10k NUL controls
    adversarial = ("\x1b[s" * 10_000) + ("\x00" * 10_000)
    t0 = time.perf_counter()
    assert redact_secrets(adversarial) == adversarial
    assert (time.perf_counter() - t0) * 1000.0 < 200.0


def test_round1_critical2_quoted_basic_trailing_delimiters_and_json_escaped_quotes() -> None:
    for payload in (
        'Basic "dXNlcjpwYXNz@"',
        'Basic "dXNlcjpwYXNz@example.com"',
        'Basic "dXNlcjpwYXNz?x=1"',
        'Basic "dXNlcjpwYXNz!"',
        'Basic "dXNlcjpwYXNz#frag"',
        "Basic 'dXNlcjpwYXNz@'",
        'Basic "dXNlcjpwYXNz%40"',
        r'Basic \"dXNlcjpwYXNz@\"',
        'Basic:"dXNlcjpwYXNz@"',
        '{"h":"Bearer \\"REALTOKEN99\\""}',
        '{"h":"Basic \\"dXNlcjpwYXNz\\""}',
        '{"h":"Token \\"MYSECRET99\\""}',
        '{"h":"HMAC-SHA256 \\"mykey:SIG123456\\""}',
        '{"h":"Bearer \\\'REALTOKEN99\\\'"}',
    ):
        red = redact_secrets(payload)
        for secret_tok in ("dXNlcjpwYXNz", "REALTOKEN99", "MYSECRET99", "SIG123456"):
            assert secret_tok not in red, f"CRITICAL-2 leak on {payload!r} -> {red!r}"
        assert REDACTED in red
        assert redact_secrets(red) == red  # Idempotent

    # Zero false positives on benign prose / RFC 9110 / non-escape percent / closing quotes
    for benign in (
        "Basic 100%valid",
        'Basic "100%valid"',
        '{"error":"missing Bearer ","code":"ERR_401"}',
        '{"h":"Bearer realm=\\"paymos\\""}',
        '{"a":"foo \\"missing Bearer \\"bar"}',
        '{"h":"Bearer realm=\\\\\\"paymos\\\\\\""}',
    ):
        assert redact_secrets(benign) == benign, f"CRITICAL-2 false positive on {benign!r}"


def test_round1_critical3_backslash_and_percent_intermediate_pass_bypasses() -> None:
    for payload, needle in (
        ("%73k\x1b[31m_test_%2520SECRET99", "SECRET99"),
        ("sk_test_%20SECRET99", "SECRET99"),
        ("sk_test_\\u0020SECRET99", "SECRET99"),
        ("sk_test_\\u{000020}SECRET99", "SECRET99"),
        ("sk_test_foo\\u0041bar", "foo"),
        ("sk_test_foo\\u{000041}bar", "foo"),
        ("Bearer foo\\\\bar", "foo"),
        ("Bearer foo\\/bar", "foo"),
        ("Bearer foo\\x41bar", "foo"),
        ("Bearer foo\\u0041bar", "foo"),
        ("Bearer foo\\u{000041}bar", "foo"),
        ("Bearer \\u0020SECRET99", "SECRET99"),
        ("Token foo\\u0041bar", "foo"),
        ("HMAC-SHA256 key\\u003aSIG123456", "SIG123456"),
    ):
        red = redact_secrets(payload)
        assert needle not in red and REDACTED in red, f"CRITICAL-3 leak on {payload!r} -> {red!r}"

    # Must NOT over-redact non-leading %20 text after credential body
    assert redact_secrets("sk_test_REAL%20hello") == f"{REDACTED}%20hello"


def test_round1_critical4_all_six_latency_and_memory_benchmarks() -> None:
    all_5_plus_vt = "\x1b]0;a\x07\x1bPb\x1b\\\x1bXc\x1b\\\x1b^d\x1b\\\x1b_e\x1b\\\x1b7\x1b8\x1b1"
    all_5_plus_vt_6pct = all_5_plus_vt + "%252525252561"

    # Benchmark 1: 100 KB explicit hit (< 200 ms, < 40 MB peak RAM)
    b1_payload = all_5_plus_vt_6pct + "\x1b[a Bearer Basic v1 pk_" + ("x" * 100_000) + " myexplicitsecret99"
    t0 = time.perf_counter()
    b1_out = redact_secrets(b1_payload, ("myexplicitsecret99",))
    b1_ms = (time.perf_counter() - t0) * 1000.0
    assert "myexplicitsecret99" not in b1_out and REDACTED in b1_out
    assert b1_ms < 200.0, f"B1 latency {b1_ms:.2f}ms >= 200ms"

    tracemalloc.start()
    _ = redact_secrets(b1_payload, ("myexplicitsecret99",))
    _, b1_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert b1_peak < 40 * 1024 * 1024, f"B1 peak RAM {b1_peak / 1e6:.2f}MB >= 40MB"

    # Benchmark 2: 26 KB \x1bM + active secret (< 80 ms)
    b2_payload = all_5_plus_vt_6pct + "\x1bM Bearer Basic v1 pk_" + ("x" * 26_000) + " sk_test_active_secret_99"
    t0 = time.perf_counter()
    b2_out = redact_secrets(b2_payload)
    b2_ms = (time.perf_counter() - t0) * 1000.0
    assert "sk_test_active_secret_99" not in b2_out and REDACTED in b2_out
    assert b2_ms < 80.0, f"B2 latency {b2_ms:.2f}ms >= 80ms"

    # Benchmark 3: 26 KB Basic mode + active secret (< 80 ms)
    b3_payload = all_5_plus_vt_6pct + " Basic mode " + ("x" * 26_000) + " sk_test_active_secret_99"
    t0 = time.perf_counter()
    b3_out = redact_secrets(b3_payload)
    b3_ms = (time.perf_counter() - t0) * 1000.0
    assert "sk_test_active_secret_99" not in b3_out and REDACTED in b3_out
    assert b3_ms < 80.0, f"B3 latency {b3_ms:.2f}ms >= 80ms"

    # Benchmark 4: 27.2 KB "%252525252520" + (all_5_plus_vt * 800) (< 100 ms)
    b4_payload = "%252525252520" + (all_5_plus_vt * 800)
    t0 = time.perf_counter()
    b4_out = redact_secrets(b4_payload)
    b4_ms = (time.perf_counter() - t0) * 1000.0
    assert b4_out == b4_payload
    assert b4_ms < 100.0, f"B4 latency {b4_ms:.2f}ms >= 100ms"

    # Benchmark 5: 26 KB WWW-Authenticate benign (< 50 ms, unredacted)
    b5_payload = (
        all_5_plus_vt_6pct
        + ' WWW-Authenticate: Basic realm="Paymos", Bearer error="invalid_token" '
        + ("x" * 26_000)
    )
    t0 = time.perf_counter()
    b5_out = redact_secrets(b5_payload)
    b5_ms = (time.perf_counter() - t0) * 1000.0
    assert b5_out == b5_payload
    assert b5_ms < 50.0, f"B5 latency {b5_ms:.2f}ms >= 50ms"

    # Benchmark 6: 1 MB decoy flood (< 400 ms, fail-closed)
    b6_payload = all_5_plus_vt_6pct + " Bearer Basic v1 pk_" + ("x" * 1_000_000)
    t0 = time.perf_counter()
    b6_out = redact_secrets(b6_payload)
    b6_ms = (time.perf_counter() - t0) * 1000.0
    assert b6_out == REDACTED
    assert b6_ms < 400.0, f"B6 latency {b6_ms:.2f}ms >= 400ms"


@pytest.mark.parametrize(
    ("name", "payload", "secrets", "needle"),
    [
        # R2-HIGH-1 Sub-class A: Mid-prefix / multi-CSI + inner 0-param reset (11 PoCs)
        ("r2_mid_sk_t_m", "sk_\x1b[t\x1b[mest_SECRET99", (), "SECRET99"),
        ("r2_mid_sk_t_s", "sk_\x1b[t\x1b[sest_SECRET99", (), "SECRET99"),
        ("r2_mid_s_k_m", "s\x1b[k\x1b[m_test_SECRET99", (), "SECRET99"),
        ("r2_mid_sk_us_m", "sk\x1b[_\x1b[mtest_SECRET99", (), "SECRET99"),
        ("r2_mid_sk_e_m", "sk_t\x1b[e\x1b[mst_SECRET99", (), "SECRET99"),
        ("r2_mid_wh_s_m", "wh\x1b[s\x1b[mec_SECRET99", (), "SECRET99"),
        ("r2_mid_be_a_m", "Be\x1b[a\x1b[mrer SECRETTOKEN99", (), "SECRETTOKEN99"),
        ("r2_mid_ba_s_m", "Ba\x1b[s\x1b[mic dXNlcjpwYXNz", (), "dXNlcjpwYXNz"),
        ("r2_mid_explicit_s_m", "my\x1b[s\x1b[mecret123", ("mysecret123",), "cret123"),
        ("r2_mid_nf_t_m", "sk_\x1b t\x1b[mest_SECRET99", (), "SECRET99"),
        ("r2_multi_csi_s_k_m", "\x1b[s\x1b[k\x1b[m_test_SECRET99", (), "SECRET99"),
        # R2-HIGH-1 Sub-class B: CSI numeric params / intermediates eating bodies (2 PoCs + proactive siblings)
        ("r2_v1_csi_num", "v1=012345678\x1b[0123456789abcdef", (), "0123456789abcdef"),
        ("r2_v1_csi_num_m", "v1=0123456789\x1b[0123456789a\x1b[mbcdef", (), "0123456789a"),
        ("r2_sk_csi_num", "sk_test_\x1b[01234567890123456789a", (), "01234567890123456789a"),
        ("r2_bearer_csi_num", "Bearer \x1b[12345678901234567890x", (), "12345678901234567890x"),
        ("r2_basic_nf_inter", "Basic \x1b+++///+++A", (), "+++///+++A"),
        ("r2_csi_1sk", "\x1b[1sk_test_SECRET99", (), "SECRET99"),
        ("r2_csi_31sk_31m", "\x1b[31sk\x1b[31m_test_SECRET99", (), "SECRET99"),
        ("r2_csi_1basic", "\x1b[1Basic dXNlcjpwYXNz", (), "dXNlcjpwYXNz"),
        ("r2_csi_1v1", "\x1b[1v1=0123456789abcdef0123456789abcdef", (), "0123456789abcdef"),
        # Aborted \x1b[ (no final byte, not \x1b[REDACTED]) + 2-byte ESC inside optional-CSI scanner
        ("r2_aborted_csi_v1", "v1=\x1b[0123456789012345", (), "0123456789012345"),
        ("r2_aborted_csi_sk", "sk_test_\x1b[0123456789012345", (), "0123456789012345"),
        ("r2_aborted_csi_bearer", "Bearer \x1b[1234567890123456", (), "1234567890123456"),
        ("r2_opt_esc2_k", "\x1b[s\x1bk\x1b[m_test_SECRET99", (), "SECRET99"),
        ("r2_opt_esc2_v1_7", "\x1b[v1\x1b[m=\x1b70123456789abcde", (), "0123456789abcde"),
        ("r2_opt_hmac_sgr_m", "h\x1b[mac-sha256 mykey:SIG123456", (), "SIG123456"),
    ],
)
def test_round2_high1_mid_prefix_csi_and_numeric_param_bypasses(
    name: str,
    payload: str,
    secrets: tuple[str, ...],
    needle: str,
) -> None:
    red = redact_secrets(payload, secrets)
    assert needle not in red and REDACTED in red, f"R2-HIGH-1 redact leak on {name}: {red!r}"
    assert redact_secrets(red, secrets) == red

    disp = sanitize_for_display(payload, secrets)
    assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
        f"R2-HIGH-1 sanitize leak on {name}: {disp!r}"
    )


def test_round2_high1_sgr_zero_false_positives_and_adversarial_linear_body_scans() -> None:
    # Exact SGR boundary preservation & zero SGR false positives
    assert redact_secrets("\x1b[31msk_test_SECRET99\x1b[0m done") == f"\x1b[31m{REDACTED}\x1b[0m done"
    for benign in (
        "\x1b[31mHello World\x1b[0m",
        'WWW-Authenticate: Basic realm="Paymos"',
        '\x1b[31mWWW-Authenticate: Basic realm="Paymos"\x1b[0m',
        '\x1b[31mWWW-Authenticate: Basic realm="Paymos"\x1b[0m, Bearer error="invalid_token"\x1b[0m',
        "v1=0123456789abcde\x1b[0m",
        "task\x1b[31m_live_1",
        "orders\x1b[31m_live_1",
        "\x1b[31mBasic mode\x1b[0m",
        "\x1b[31msk_test_****\x1b[0m",
        f"\x1b[{REDACTED}",
    ):
        assert redact_secrets(benign) == benign, f"SGR false positive on {benign!r}"

    # Strictly O(N) body-scanner non-match watermarks (< 50 ms each)
    for label, payload in (
        ("bearer_800_ws_3200", ("\x1b[B\x1b[e\x1b[a\x1b[r\x1b[e\x1b[r" * 800) + (" " * 3200)),
        ("bearer_800_token", ("\x1b[B\x1b[e\x1b[a\x1b[r\x1b[e\x1b[r" * 800) + " token"),
        ("bearer_800_ws_token", ("\x1b[B\x1b[e\x1b[a\x1b[r\x1b[e\x1b[r" * 800) + (" " * 3200) + " token"),
        ("v1_800_ws_3200", ("\x1b[v\x1b 1" * 800) + (" " * 3200)),
    ):
        t0 = time.perf_counter()
        out = redact_secrets(payload)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert out == payload
        assert elapsed_ms < 50.0, f"{label} took {elapsed_ms:.2f}ms (budget 50ms)"


@pytest.mark.parametrize(
    ("name", "payload", "needle"),
    [
        # R3-HIGH-1: v1= numeric-param CSI hex-eating + non-SGR 0-param CSI (\x1b[K / \x1b[J)
        ("r3_v1_csi_num_K", "v1=012345678\x1b[0123456789a\x1b[Kbcdef", "0123456789a"),
        ("r3_v1_csi_num_J", "v1=012345678\x1b[0123456789a\x1b[Jbcdef", "0123456789a"),
        ("r3_v1_short_csi_num_K", "v1=01234\x1b[0123456789a\x1b[Kbcdef", "0123456789a"),
        ("r3_v1_c1_csi_num_K", "v1=012345678\u009b0123456789a\x1b[Kbcdef", "0123456789a"),
        ("r3_v1_lead_csi_num_K", "v1=\x1b[0123456789a\x1b[Kbcdef", "0123456789a"),
        # R3-HIGH-2: adjacent split same-scheme auth with trailing CSI
        ("r3_adj_split_bearer_2", "B\x1b[e\x1b[marer B\x1b[e\x1b[marer\x1b[m SECRETTOKEN99", "SECRETTOKEN99"),
        ("r3_adj_bearer_split", "Bearer B\x1b[e\x1b[marer\x1b[m SECRETTOKEN99", "SECRETTOKEN99"),
        ("r3_adj_basic_split", "Basic B\x1b[a\x1b[msic\x1b[m dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("r3_adj_token_split", "Token T\x1b[o\x1b[mken\x1b[m SECRETTOKEN99", "SECRETTOKEN99"),
    ],
)
def test_round3_high1_and_high2_regressions(name: str, payload: str, needle: str) -> None:
    red = redact_secrets(payload)
    assert needle not in red and REDACTED in red, f"R3 redact leak on {name}: {red!r}"
    assert redact_secrets(red) == red

    disp = sanitize_for_display(payload)
    assert needle not in disp and REDACTED in disp and not contains_control_char(disp), (
        f"R3 sanitize leak on {name}: {disp!r}"
    )

    # Zero FP checks preserved alongside R3-HIGH-1
    assert redact_secrets("v1=0123456789abcde\x1b[0m") == "v1=0123456789abcde\x1b[0m"
    assert redact_secrets("v1=0123456789abcde\x1b[K") == "v1=0123456789abcde\x1b[K"
