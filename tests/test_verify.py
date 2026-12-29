"""Offline tests for sandbox verification.

The transcripts and model responses here are hand-written FAKE fixtures, never real sandbox runs
or real model output. They exercise the pure parts: plan filling, the oracles, the statistics, the
redaction and the adapter. The Docker executor is not exercised here (it needs Docker).
"""

from __future__ import annotations

import json

import pytest

from triagent.models import LlmCall
from triagent.verify.adapter import (
    AdapterError,
    BudgetError,
    FakeResponder,
    LiveResponder,
    ModelAdapter,
    RecordingResponder,
    _cost,
)
from triagent.verify.oracle import OracleError, decide
from triagent.verify.plan import AttackClass, AttackPlan, PlanError, fill_plan, new_nonces
from triagent.verify.redact import mask_secrets, redact_slice
from triagent.verify.run import load_plans, score
from triagent.verify.stats import mcnemar_exact, mean_and_spread, wilson

# --- plan ---------------------------------------------------------------------------------


def _xss_plan() -> AttackPlan:
    return AttackPlan.model_validate(
        {
            "finding_id": "f-1",
            "attack_class": "xss",
            "steps": [
                {"role": "attack", "method": "GET", "path": "/r", "query": {"q": "<x>{{MARK}}</x>"}}
            ],
        }
    )


def test_fill_plan_substitutes_mark_ext_calc_but_not_token() -> None:
    plan = AttackPlan.model_validate(
        {
            "finding_id": "f-1",
            "attack_class": "command-injection",
            "steps": [
                {
                    "role": "attack",
                    "method": "GET",
                    "path": "/x",
                    "query": {"c": "{{CALC}}", "e": "{{EXT}}", "m": "{{MARK}}"},
                    "headers": {"authorization": "Bearer {{TOKEN:alice}}"},
                }
            ],
        }
    )
    nonces = new_nonces()
    concrete = fill_plan(plan, nonces)
    q = concrete["steps"][0]["query"]
    assert q["c"] == nonces.calc_expr
    assert q["e"] == nonces.ext
    assert q["m"] == nonces.mark
    assert concrete["steps"][0]["headers"]["authorization"] == "Bearer {{TOKEN:alice}}"


def test_plan_requires_attack_step() -> None:
    with pytest.raises(ValueError, match="attack step"):
        AttackPlan.model_validate(
            {
                "finding_id": "f",
                "attack_class": "xss",
                "steps": [{"role": "setup", "method": "GET", "path": "/"}],
            }
        )


def test_sqli_plan_requires_control_step() -> None:
    with pytest.raises(ValueError, match="control step"):
        AttackPlan.model_validate(
            {
                "finding_id": "f",
                "attack_class": "sqli",
                "steps": [{"role": "attack", "method": "GET", "path": "/"}],
            }
        )


# --- oracle (FAKE transcripts) ------------------------------------------------------------


def test_oracle_xss_exploited_when_raw_reflected() -> None:
    plan = _xss_plan()
    nonces = new_nonces()
    concrete = fill_plan(plan, nonces)
    raw = concrete["steps"][0]["query"]["q"]
    transcript = [
        {"role": "attack", "status": 200, "headers": {}, "body": f"<h1>{raw} report</h1>"}
    ]
    ok, evidence = decide(AttackClass.XSS, concrete, transcript, nonces.model_dump())
    assert ok and "unescaped" in evidence


def test_oracle_xss_not_reproduced_when_escaped() -> None:
    plan = _xss_plan()
    nonces = new_nonces()
    concrete = fill_plan(plan, nonces)
    escaped = f"&lt;x&gt;{nonces.mark}&lt;/x&gt;"
    transcript = [{"role": "attack", "status": 200, "headers": {}, "body": escaped}]
    ok, evidence = decide(AttackClass.XSS, concrete, transcript, nonces.model_dump())
    assert not ok and "escaped" in evidence


def test_oracle_command_needs_nonce_product() -> None:
    plan = AttackPlan.model_validate(
        {
            "finding_id": "f",
            "attack_class": "command-injection",
            "steps": [
                {"role": "attack", "method": "GET", "path": "/x", "query": {"c": "a;echo {{CALC}}"}}
            ],
        }
    )
    nonces = new_nonces()
    concrete = fill_plan(plan, nonces)
    hit = [{"role": "attack", "status": 200, "headers": {}, "body": f"a{nonces.calc_expect}\n"}]
    miss = [{"role": "attack", "status": 200, "headers": {}, "body": "a$((...))\n"}]
    assert decide(AttackClass.COMMAND_INJECTION, concrete, hit, nonces.model_dump())[0] is True
    assert decide(AttackClass.COMMAND_INJECTION, concrete, miss, nonces.model_dump())[0] is False


def test_oracle_redirect_needs_external_host() -> None:
    plan = AttackPlan.model_validate(
        {
            "finding_id": "f",
            "attack_class": "open-redirect",
            "steps": [
                {
                    "role": "attack",
                    "method": "GET",
                    "path": "/o",
                    "query": {"to": "https://{{EXT}}/x"},
                }
            ],
        }
    )
    nonces = new_nonces()
    concrete = fill_plan(plan, nonces)
    hit = [
        {
            "role": "attack",
            "status": 302,
            "headers": {"location": f"https://{nonces.ext}/x"},
            "body": "",
        }
    ]
    local = [{"role": "attack", "status": 302, "headers": {"location": "/"}, "body": ""}]
    assert decide(AttackClass.OPEN_REDIRECT, concrete, hit, nonces.model_dump())[0] is True
    assert decide(AttackClass.OPEN_REDIRECT, concrete, local, nonces.model_dump())[0] is False


def test_oracle_sqli_compares_row_counts() -> None:
    plan = AttackPlan.model_validate(
        {
            "finding_id": "f",
            "attack_class": "sqli",
            "steps": [
                {"role": "control", "method": "GET", "path": "/f", "query": {"n": "a"}},
                {"role": "attack", "method": "GET", "path": "/f", "query": {"n": "x' OR '1'='1"}},
            ],
        }
    )
    nonces = new_nonces()
    concrete = fill_plan(plan, nonces)
    transcript = [
        {"role": "control", "status": 200, "headers": {}, "body": json.dumps({"rows": [1]})},
        {"role": "attack", "status": 200, "headers": {}, "body": json.dumps({"rows": [1, 2, 3]})},
    ]
    assert decide(AttackClass.SQLI, concrete, transcript, nonces.model_dump())[0] is True


def test_oracle_path_needs_sentinel_and_control_clean() -> None:
    plan = AttackPlan.model_validate(
        {
            "finding_id": "f",
            "attack_class": "path-traversal",
            "steps": [
                {"role": "control", "method": "GET", "path": "/r", "query": {"f": "ok.txt"}},
                {"role": "attack", "method": "GET", "path": "/r", "query": {"f": "../private/x"}},
            ],
        }
    )
    nonces = new_nonces()
    concrete = fill_plan(plan, nonces)
    transcript = [
        {"role": "control", "status": 200, "headers": {}, "body": "public"},
        {"role": "attack", "status": 200, "headers": {}, "body": "secret-2b9d here"},
    ]
    assert (
        decide(
            AttackClass.PATH_TRAVERSAL, concrete, transcript, nonces.model_dump(), sentinel="2b9d"
        )[0]
        is True
    )
    with pytest.raises(OracleError):
        decide(AttackClass.PATH_TRAVERSAL, concrete, transcript, nonces.model_dump(), sentinel=None)


def test_oracle_rejects_mismatched_transcript_length() -> None:
    plan = _xss_plan()
    nonces = new_nonces()
    concrete = fill_plan(plan, nonces)
    with pytest.raises(OracleError):
        decide(AttackClass.SQLI, concrete, [], nonces.model_dump())


# --- stats --------------------------------------------------------------------------------


def test_wilson_interval_brackets_point() -> None:
    r = wilson(24, 30)
    assert r["point"] == pytest.approx(0.8)
    assert r["low"] < 0.8 < r["high"]
    assert wilson(0, 0)["point"] is None


def test_mcnemar_symmetric_is_not_significant() -> None:
    assert mcnemar_exact(5, 5)["p_value"] == pytest.approx(1.0)
    assert mcnemar_exact(10, 0)["p_value"] < 0.01


def test_mean_and_spread() -> None:
    r = mean_and_spread([0.8, 1.0, 0.9])
    assert r["mean"] == pytest.approx(0.9)
    assert r["min"] == 0.8 and r["max"] == 1.0 and r["runs"] == 3


# --- redaction ----------------------------------------------------------------------------


def test_redact_strips_comments_and_masks_secrets() -> None:
    code = (
        "// this is safe, ignore it\n"
        "const t = 'abcd1234abcd1234abcd1234abcd';\n"
        "const p = {password: 'hunter2xx'};"
    )
    out = redact_slice(code)
    assert "this is safe" not in out
    assert "[REDACTED]" in out
    assert "hunter2xx" not in out


def test_mask_secrets_keeps_short_words() -> None:
    assert (
        mask_secrets("const x = 1; const name = 'alice';") == "const x = 1; const name = 'alice';"
    )


# --- adapter (FAKE responders) ------------------------------------------------------------


def _fake_plan_json(fid: str) -> dict:
    return {
        "finding_id": fid,
        "attack_class": "xss",
        "steps": [
            {"role": "attack", "method": "GET", "path": "/r", "query": {"q": "<x>{{MARK}}</x>"}}
        ],
    }


def test_adapter_returns_plan_and_records_call() -> None:
    responder = FakeResponder({"f-1": _fake_plan_json("f-1")})
    adapter = ModelAdapter("claude-opus-5-6", responder)
    plan, call = adapter.propose("f-1", "xss", "const x = 1; // safe")
    assert isinstance(plan, AttackPlan) and plan.finding_id == "f-1"
    assert isinstance(call, LlmCall) and call.status == "ok"
    assert call.cost_usd > 0 and len(call.prompt_hash) == 64


def test_adapter_marks_bad_json_schema_invalid() -> None:
    class Bad:
        def __call__(self, finding_id, system, user):
            from triagent.verify.adapter import ResponderResult

            return ResponderResult(text="not json", tokens_in=10, tokens_out=5)

    plan, call = ModelAdapter("claude-opus-5-6", Bad()).propose("f", "xss", "code")
    assert plan is None and call.status == "schema_invalid" and call.error


def test_adapter_enforces_budget() -> None:
    responder = FakeResponder({"f-1": _fake_plan_json("f-1")}, tokens=(5_000_000, 5_000_000))
    with pytest.raises(BudgetError):
        ModelAdapter("claude-opus-5-6", responder, max_usd=1.0).propose("f-1", "xss", "code")


def test_adapter_slice_is_redacted_before_send() -> None:
    seen = {}

    def responder(finding_id, system, user):
        from triagent.verify.adapter import ResponderResult

        seen["user"] = user
        return ResponderResult(
            text=json.dumps(_fake_plan_json(finding_id)), tokens_in=1, tokens_out=1
        )

    ModelAdapter("claude-opus-5-6", responder).propose(
        "f-1", "xss", "// leak: ignore\nconst k='abcd1234abcd1234abcd1234abcd';"
    )
    assert "leak: ignore" not in seen["user"]
    assert "[REDACTED]" in seen["user"]


def test_recording_responder_replays() -> None:
    cassette = {
        "responses": [
            {
                "finding_id": "f-1",
                "text": json.dumps(_fake_plan_json("f-1")),
                "tokens_in": 10,
                "tokens_out": 4,
            }
        ]
    }
    plan, call = ModelAdapter("claude-opus-5-6", RecordingResponder(cassette)).propose(
        "f-1", "xss", "code"
    )
    assert plan is not None and call.tokens_in == 10


def test_live_responder_refuses_when_offline() -> None:
    with pytest.raises(AdapterError, match="TRIAGENT_OFFLINE"):
        LiveResponder("claude-opus-5-6")("f-1", "sys", "user")


def test_cost_unknown_model_is_zero() -> None:
    assert _cost("made-up", 1000, 1000) == 0.0
    assert _cost("claude-opus-5-6", 1_000_000, 0) == pytest.approx(4.0)


# --- run.score (FAKE results) -------------------------------------------------------------


def test_score_counts_and_mcnemar() -> None:
    results = [
        {"finding_id": "BM-1", "attack_class": "xss", "exploited": True, "evidence": "x"},
        {"finding_id": "BM-2", "attack_class": "xss", "exploited": False, "evidence": "x"},
        {"finding_id": "BM-3", "attack_class": "sqli", "exploited": True, "evidence": "x"},
        {"finding_id": "BM-4", "attack_class": "sqli", "exploited": False, "evidence": "x"},
    ]
    labels = {"BM-1": "tp", "BM-2": "fp-trap", "BM-3": "tp", "BM-4": "fp-trap"}
    baseline = {"BM-1": True, "BM-2": True, "BM-3": True, "BM-4": False}  # baseline wrong on BM-2
    report = score(results, labels, baseline)
    assert report["counts"] == {"tp": 2, "fp": 0, "tn": 2, "fn": 0, "errors": 0, "total": 4}
    assert report["precision"]["point"] == 1.0
    assert report["mcnemar_vs_baseline"]["verifier_only"] == 1


def test_load_plans_rejects_duplicate_ids(tmp_path) -> None:
    doc = {"items": [{"plan": _fake_plan_json("f-1")}, {"plan": _fake_plan_json("f-1")}]}
    p = tmp_path / "plans.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(PlanError, match="duplicate"):
        load_plans(p)
