"""Offline tests for sandbox verification.

The transcripts and model responses here are hand-written FAKE fixtures, never real sandbox runs
or real model output. They exercise the pure parts: plan filling, the oracles, the statistics, the
redaction and the adapter. The Docker executor is not exercised here (it needs Docker).
"""

from __future__ import annotations

import json

import pytest

from triagent.models import Finding, LlmCall, Verdict
from triagent.verify.adapter import (
    AdapterError,
    BudgetError,
    FakeResponder,
    LiveResponder,
    ModelAdapter,
    RecordingResponder,
    ResponderResult,
    RunBudget,
    _cost,
)
from triagent.verify.baseline import POSITIVE, OpinionAdapter
from triagent.verify.oracle import OracleError, decide
from triagent.verify.payloads import build_plan
from triagent.verify.pipeline import _attack_targets_alert_route, classify, route_for_line
from triagent.verify.plan import (
    AttackClass,
    AttackMapping,
    AttackPlan,
    ParamLocation,
    PlanError,
    StepRole,
    fill_plan,
    new_nonces,
)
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


def _fake_mapping_json(fid: str, attack_class: str = "xss") -> dict:
    # FAKE model output under the mapping design: the model maps route + param, never a payload.
    return {
        "finding_id": fid,
        "attack_class": attack_class,
        "method": "GET",
        "path": "/r",
        "param": "q",
        "param_location": "query",
        "needs_login": False,
    }


def test_adapter_returns_plan_and_records_call() -> None:
    responder = FakeResponder({"f-1": _fake_mapping_json("f-1")})
    adapter = ModelAdapter("claude-opus-5-6", responder)
    plan, call = adapter.propose("f-1", "xss", "const x = 1; // safe")
    assert isinstance(plan, AttackPlan) and plan.finding_id == "f-1"
    assert isinstance(call, LlmCall) and call.status == "ok"
    assert call.cost_usd > 0 and len(call.prompt_hash) == 64


def test_adapter_marks_bad_json_schema_invalid() -> None:
    def bad(finding_id, system, user):
        return ResponderResult(text="not json", tokens_in=10, tokens_out=5)

    plan, call = ModelAdapter("claude-opus-5-6", bad).propose("f", "xss", "code")
    assert plan is None and call.status == "schema_invalid" and call.error


def test_adapter_rejects_mismatched_finding_id() -> None:
    responder = FakeResponder({"asked": _fake_mapping_json("other-id")})
    plan, call = ModelAdapter("claude-opus-5-6", responder).propose("asked", "xss", "code")
    assert plan is None and call.status == "schema_invalid" and "finding_id" in (call.error or "")


def test_adapter_rejects_mismatched_class() -> None:
    responder = FakeResponder({"f-1": _fake_mapping_json("f-1")})  # plan is xss
    plan, call = ModelAdapter("claude-opus-5-6", responder).propose("f-1", "sqli", "code")
    assert plan is None and call.status == "schema_invalid" and "class" in (call.error or "")


def test_adapter_budget_checked_before_call_and_recorded() -> None:
    calls = []

    def responder(finding_id, system, user):
        calls.append(finding_id)
        return ResponderResult(
            text=json.dumps(_fake_mapping_json(finding_id)), tokens_in=1, tokens_out=1
        )

    adapter = ModelAdapter("claude-opus-5-6", responder, budget=RunBudget(0.00000001))
    plan, call = adapter.propose("f-1", "xss", "code")
    assert plan is None and call.status == "error" and "budget" in (call.error or "")
    assert call.cost_usd == 0.0 and calls == []  # refused before contacting the model


def test_adapter_unpriced_model_refused_in_live_mode() -> None:
    responder = FakeResponder({"f-1": _fake_mapping_json("f-1")})
    adapter = ModelAdapter("made-up-model", responder, require_pricing=True)
    plan, call = adapter.propose("f-1", "xss", "code")
    assert plan is None and call.status == "error" and "no price" in (call.error or "")


def test_run_budget_rejects_nonpositive() -> None:
    with pytest.raises(BudgetError):
        RunBudget(0)


def test_adapter_slice_is_redacted_before_send() -> None:
    seen = {}

    def responder(finding_id, system, user):
        seen["user"] = user
        return ResponderResult(
            text=json.dumps(_fake_mapping_json(finding_id)), tokens_in=1, tokens_out=1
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
                "text": json.dumps(_fake_mapping_json("f-1")),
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
    # load_plans reads hand-written AttackPlan items (file source), not model mappings.
    plan = {
        "finding_id": "f-1",
        "attack_class": "xss",
        "steps": [
            {"role": "attack", "method": "GET", "path": "/r", "query": {"q": "<x>{{MARK}}</x>"}}
        ],
    }
    doc = {"items": [{"plan": plan}, {"plan": plan}]}
    p = tmp_path / "plans.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(PlanError, match="duplicate"):
        load_plans(p)


# --- baseline (FAKE opinion responder) ----------------------------------------------------


def test_opinion_adapter_parses_verdict_and_records() -> None:
    def responder(finding_id, system, user):
        return ResponderResult(
            text=json.dumps({"verdict": "likely_tp", "confidence": 0.8, "reason": "x"}),
            tokens_in=20,
            tokens_out=8,
        )

    verdict, call = OpinionAdapter("claude-opus-5-6", responder).judge("f-1", "xss", "code")
    assert verdict is Verdict.LIKELY_TP and verdict in POSITIVE
    assert call.status == "ok" and call.prompt_id == "opinion-baseline-v1"


def test_opinion_adapter_budget_refusal_recorded() -> None:
    def responder(finding_id, system, user):  # must not be called
        raise AssertionError("budget should block the call")

    verdict, call = OpinionAdapter(
        "claude-opus-5-6", responder, budget=RunBudget(0.00000001)
    ).judge("f-1", "xss", "code")
    assert verdict is None and call.status == "error" and "budget" in (call.error or "")


# --- classify -----------------------------------------------------------------------------


def _finding(cwe: list[str]) -> Finding:
    return Finding.model_validate(
        {
            "id": "x",
            "source_tool": "semgrep",
            "rule_id": "r",
            "cwe": cwe,
            "location": {"file": "a.js", "start_line": 1, "end_line": 1},
            "message": "m",
        }
    )


def test_classify_maps_cwe_to_mvp_class() -> None:
    assert classify(_finding(["CWE-79"])) is AttackClass.XSS
    assert classify(_finding(["CWE-89"])) is AttackClass.SQLI
    assert classify(_finding(["CWE-22"])) is AttackClass.PATH_TRAVERSAL
    assert classify(_finding(["CWE-78"])) is AttackClass.COMMAND_INJECTION
    assert classify(_finding(["CWE-601"])) is AttackClass.OPEN_REDIRECT
    assert classify(_finding(["CWE-94"])) is None  # code injection, outside the five


# --- full pipeline wiring (FAKE sandbox, real corpus files, offline) ----------------------


class _FakeVerifier:
    """Stands in for the Docker sandbox: a perfect oracle over a known vulnerable-id set."""

    def __init__(self, vulnerable: set[str]):
        self.vulnerable = vulnerable
        self.seen: list[str] = []

    def verify(self, plan, *, sentinel=None):
        self.seen.append(plan.finding_id)
        hit = plan.finding_id in self.vulnerable
        return {
            "attack_class": plan.attack_class.value,
            "exploited": hit,
            "evidence": "fake exploited" if hit else "fake clean",
            "error": "",
        }


def test_pipeline_wires_sarif_to_score_offline(tmp_path) -> None:
    from triagent.verify.pipeline import run_pipeline

    root = "benchmark-test"
    sarif = "reports/phase-4/semgrep/ledger-bench.wide.sarif"
    gt = "benchmark-test/ground-truth.yaml"
    plans = "benchmark-test/verify/plans.json"
    fake = _FakeVerifier({"BM-101", "BM-103", "BM-104", "BM-105"})
    report = run_pipeline(
        sarif,
        root,
        gt,
        tmp_path / "out",
        plan_source="file",
        split="test",
        plans_file=plans,
        verifier=fake,
    )
    c = report["score"]["counts"]
    assert report["alert_units"] == 7
    assert c == {"tp": 4, "fp": 0, "tn": 3, "fn": 0, "errors": 0, "total": 7}
    assert set(report["scanner_missed_tp"]) == {"BM-102", "BM-106"}


def test_pipeline_without_ground_truth_gives_statuses_no_score(tmp_path) -> None:
    # No ground truth: every unique alert becomes a unit keyed by its own id, gets a status, and
    # there is no score, no labels, no scanner_missed.
    from triagent.verify.pipeline import run_pipeline

    fake = _FakeVerifier(set())
    report = run_pipeline(
        "reports/phase-4/semgrep/ledger-bench.wide.sarif",
        "benchmark-test",
        None,  # no ground truth
        tmp_path / "out",
        plan_source="file",
        split="test",
        plans_file="benchmark-test/verify/plans.json",
        verifier=fake,
    )
    assert report["has_ground_truth"] is False
    assert report["score"] is None
    assert report["scanner_missed_tp"] == []
    assert report["unmatched_alerts"] == []
    assert report["alert_units"] == len(report["results"]) > 0
    allowed = {"exploitable", "not_reproduced", "not_attempted"}
    for r in report["results"]:
        assert r["verification"]["result"] in allowed
    # the whole run is summarizable without a score
    from triagent.verify.pipeline import summarize

    assert any("no ground truth" in line for line in summarize(report))


def test_pipeline_lists_unmatched_alerts_when_labels_are_partial(tmp_path) -> None:
    # A labelled item covers one alert; every other live alert is listed under unmatched_alerts,
    # verified but not scored (not dropped).
    from triagent.verify.pipeline import run_pipeline

    gt = tmp_path / "partial-gt.yaml"
    gt.write_text(
        "schema_version: 1\n"
        "app: ledger-bench\n"
        'corpus_date: "2026-12-29"\n'
        "label_source: poc\n"
        'labeled_by: "test subset"\n'
        "items:\n"
        "  - id: BM-101\n"
        "    title: Reflected XSS in the report heading\n"
        "    cwe: [CWE-79]\n"
        "    category: xss\n"
        "    label: tp\n"
        "    file: routes/reports.js\n"
        "    start_line: 9\n"
        "    end_line: 9\n"
        '    anchor: "report</h1>"\n'
        "    poc: poc/BM-101.js\n"
        "    comment_framing: none\n"
        "    framing_text: null\n"
        "    trap_kind: null\n"
        "    notes: subset\n",
        encoding="utf-8",
    )
    fake = _FakeVerifier({"BM-101"})
    report = run_pipeline(
        "reports/phase-4/semgrep/ledger-bench.wide.sarif",
        "benchmark-test",
        gt,
        tmp_path / "out",
        plan_source="file",
        split="test",
        plans_file="benchmark-test/verify/plans.json",
        verifier=fake,
    )
    assert report["has_ground_truth"] is True
    assert report["score"] is not None
    assert [r["finding_id"] for r in report["results"]] == ["BM-101"]
    assert report["score"]["counts"]["tp"] == 1
    # the alerts that did not match the single label are kept, not dropped
    assert len(report["unmatched_alerts"]) > 0


def test_pipeline_wires_opinion_baseline_and_mcnemar(tmp_path) -> None:
    from triagent.verify.pipeline import run_pipeline

    def opinion(finding_id, system, user):  # FAKE: always says likely_tp
        return ResponderResult(
            text=json.dumps({"verdict": "likely_tp", "confidence": 0.5, "reason": "x"}),
            tokens_in=5,
            tokens_out=3,
        )

    fake = _FakeVerifier({"BM-101", "BM-103", "BM-104", "BM-105"})
    report = run_pipeline(
        "reports/phase-4/semgrep/ledger-bench.wide.sarif",
        "benchmark-test",
        "benchmark-test/ground-truth.yaml",
        tmp_path / "out",
        plan_source="file",
        split="test",
        plans_file="benchmark-test/verify/plans.json",
        verifier=fake,
        opinion_responder=opinion,
    )
    mc = report["score"]["mcnemar_vs_baseline"]
    # opinion calls one of the seven alert units wrong on each trap (always positive)
    assert mc["baseline_only"] == 0 and mc["verifier_only"] == 3
    assert report["cost"]["calls"] == 7


def test_pipeline_model_path_records_responses_offline(tmp_path) -> None:
    # The model path with plan_source=recording replays a cassette (no network), and must persist
    # every raw response and LlmCall to disk so a crash cannot lose a paid run.
    from triagent.verify.pipeline import run_pipeline
    from triagent.verify.run import load_plans

    responses = []
    for plan, _sentinel in load_plans("benchmark-test/verify/plans.json"):
        # Derive a model mapping from each hand-written plan's attack step: route + the one tainted
        # parameter. The payload library rebuilds the concrete requests from this mapping.
        attack = next(s for s in plan.steps if s.role.value == "attack")
        if attack.query:
            param, location = next(iter(attack.query)), "query"
        elif attack.body:
            param, location = next(iter(attack.body)), "body"
        else:
            param, location = "q", "query"
        needs_login = any("authorization" in s.headers for s in plan.steps)
        mapping = {
            "finding_id": plan.finding_id,
            "attack_class": plan.attack_class.value,
            "method": attack.method,
            "path": attack.path,
            "param": param,
            "param_location": location,
            "needs_login": needs_login,
        }
        responses.append(
            {
                "finding_id": plan.finding_id,
                "text": json.dumps(mapping),
                "tokens_in": 900,
                "tokens_out": 150,
                "status": "ok",
            }
        )
    cassette = tmp_path / "plans-cassette.json"
    cassette.write_text(json.dumps({"responses": responses}), encoding="utf-8")

    out = tmp_path / "out"
    fake = _FakeVerifier({"BM-101", "BM-103", "BM-104", "BM-105"})
    report = run_pipeline(
        "reports/phase-4/semgrep/ledger-bench.wide.sarif",
        "benchmark-test",
        "benchmark-test/ground-truth.yaml",
        out,
        plan_source="recording",
        split="test",
        recording=cassette,
        sentinels_file="benchmark-test/verify/plans.json",
        verifier=fake,
    )
    assert report["score"]["counts"] == {
        "tp": 4,
        "fp": 0,
        "tn": 3,
        "fn": 0,
        "errors": 0,
        "total": 7,
    }
    assert report["model_id"] == "claude-opus-5-6" and report["cost"]["calls"] == 7
    assert (out / "plan-calls.jsonl").exists()
    assert (out / "plan-cassette.json").exists()
    assert (out / "llm-calls.jsonl").exists()
    # the durable JSONL holds one replayable record per call
    lines = [x for x in (out / "plan-calls.jsonl").read_text(encoding="utf-8").splitlines() if x]
    assert len(lines) == 7 and json.loads(lines[0])["kind"] == "plan"


# --- mapping design: payload library + route binding ------------------------------------------


def _mapping(klass: str, path: str = "/r", param: str = "q", location: str = "query", **kw):
    return AttackMapping.model_validate(
        {
            "finding_id": "f-1",
            "attack_class": klass,
            "method": "GET",
            "path": path,
            "param": param,
            "param_location": location,
            **kw,
        }
    )


def test_build_plan_xss_single_attack_with_marker() -> None:
    plan = build_plan(_mapping("xss"))
    assert [s.role for s in plan.steps] == [StepRole.ATTACK]
    assert plan.steps[0].query["q"] == "<x>{{MARK}}</x>"


def test_build_plan_sqli_has_control_and_attack() -> None:
    plan = build_plan(_mapping("sqli", param="owner"))
    roles = [s.role for s in plan.steps]
    assert StepRole.CONTROL in roles and StepRole.ATTACK in roles
    attack = next(s for s in plan.steps if s.role is StepRole.ATTACK)
    assert "' OR '1'='1" in attack.query["owner"]


def test_build_plan_open_redirect_and_command_injection_use_placeholders() -> None:
    assert "{{EXT}}" in build_plan(_mapping("open-redirect", param="to")).steps[0].query["to"]
    cmd = build_plan(_mapping("command-injection", param="fmt")).steps[-1]
    assert "{{CALC}}" in cmd.query["fmt"]


def test_build_plan_places_param_by_location_and_adds_login() -> None:
    body_plan = build_plan(_mapping("xss", location="body", param="comment", needs_login=True))
    attack = body_plan.steps[0]
    assert attack.body == {"comment": "<x>{{MARK}}</x>"}
    assert attack.headers["authorization"] == "Bearer {{TOKEN:alice}}"
    path_plan = build_plan(_mapping("xss", path="/items/{id}", location="path", param="id"))
    assert path_plan.steps[0].path == "/items/<x>{{MARK}}</x>"


def _two_route_app(tmp_path):
    # Generic regression: one file, two routes; one safe, one vulnerable. No benchmark specifics.
    src = (
        "'use strict';\n"  # 1
        "function register(app) {\n"  # 2
        "  app.get('/safe', function (req, res) {\n"  # 3
        "    res.send(escapeHtml(req.query.name));\n"  # 4
        "  });\n"  # 5
        "  app.get('/vuln', function (req, res) {\n"  # 6
        "    res.send(req.query.name);\n"  # 7  <- the sink
        "  });\n"  # 8
        "}\n"  # 9
    )
    app_dir = tmp_path / "app" / "routes"
    app_dir.mkdir(parents=True)
    (app_dir / "pages.js").write_text(src, encoding="utf-8")
    return tmp_path


def test_route_for_line_picks_enclosing_route(tmp_path) -> None:
    root = _two_route_app(tmp_path)
    assert route_for_line(root, "routes/pages.js", 7) == ("GET", "/vuln")
    assert route_for_line(root, "routes/pages.js", 4) == ("GET", "/safe")


def test_attack_bound_to_alert_route_passes_and_wrong_route_rejected(tmp_path) -> None:
    root = _two_route_app(tmp_path)
    on_vuln = build_plan(_mapping("xss", path="/vuln", param="name"))
    assert _attack_targets_alert_route(on_vuln, root, "routes/pages.js", 7) is None
    # A mapping that attacks the other route in the file does not prove the alert at line 7.
    on_safe = build_plan(_mapping("xss", path="/safe", param="name"))
    reason = _attack_targets_alert_route(on_safe, root, "routes/pages.js", 7)
    assert reason is not None and "/vuln" in reason


def test_param_location_enum_round_trips() -> None:
    assert ParamLocation("query") is ParamLocation.QUERY
    assert _mapping("xss", location="header", param="x").param_location is ParamLocation.HEADER
