"""Full verification pipeline in one command (A-30, A-31, A-33).

SARIF -> ingest/dedup -> code window around each alert -> redaction -> plan (file, recording or
live model) -> sandbox -> per-class oracle -> scored report. The plan source is chosen explicitly;
live is refused while offline. Every alert keeps a status: an alert the model cannot plan for, or
whose plan the sandbox cannot reproduce, becomes not_attempted / not_reproduced and is never
dropped (I-01). When the alert's label is vulnerable, that counts as a false negative (A-33).

Only ``run_pipeline`` needs Docker, and only in the default sandbox. The wiring is tested offline
with a fake responder and a fake verifier injected through ``verifier``.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Mapping
from contextlib import nullcontext
from pathlib import Path
from typing import Any, Protocol

from triagent.audit import AuditLog
from triagent.benchmark.groundtruth import Label, load_ground_truth
from triagent.eval.metrics import _assign, normalize_path
from triagent.ingest.sarif import parse_sarif
from triagent.models import Finding, Verification, VerificationResult
from triagent.normalize import normalize_findings
from triagent.verify.adapter import (
    LIVE_MAX_TOKENS,
    PROMPT_ID,
    PROMPT_TEMPLATE,
    FakeResponder,
    LiveResponder,
    ModelAdapter,
    RecordingResponder,
    RunBudget,
    TeeResponder,
)
from triagent.verify.baseline import POSITIVE, OpinionAdapter
from triagent.verify.plan import AttackClass, AttackPlan, StepRole
from triagent.verify.run import VerifyError, load_plans, score
from triagent.verify.stats import wilson

DEFAULT_MODEL = "claude-opus-5-6"

# Neutral application facts given to the model for every alert in the benchmark corpora. Derived
# from the dev app (fieldnotes-bench) only; it leaks no label, PoC or sentinel. The two apps share
# the same login convention, so one context fits both.
BENCHMARK_APP_CONTEXT = (
    "The target is a small Express JSON API already running at http://app:3000 in the sandbox.\n"
    'Authenticate by POST /login with a JSON body {"username": ..., "password": ...}; it '
    'returns {"token": ...}. A valid test user is username "alice". To act as that user, put '
    'the placeholder {{TOKEN:alice}} in an Authorization header ("Bearer {{TOKEN:alice}}"); the '
    "runner logs in and substitutes a real token, so you never need the password.\n"
    "Request input arrives in the query string or the JSON body. Use only the routes shown in the "
    "code slice; do not assume any other endpoint exists."
)

# Scanner CWE to MVP attack class. Taken from the alert, never from the label (no label leak).
CWE_TO_CLASS = {
    79: AttackClass.XSS,
    80: AttackClass.XSS,
    74: AttackClass.XSS,
    89: AttackClass.SQLI,
    943: AttackClass.SQLI,
    22: AttackClass.PATH_TRAVERSAL,
    78: AttackClass.COMMAND_INJECTION,
    77: AttackClass.COMMAND_INJECTION,
    601: AttackClass.OPEN_REDIRECT,
    610: AttackClass.OPEN_REDIRECT,
}


class Verifier(Protocol):
    def verify(self, plan: AttackPlan, *, sentinel: str | None = ...) -> dict[str, Any]: ...


def classify(finding: Finding) -> AttackClass | None:
    """Map the alert's CWE ids to one MVP attack class, or None if outside the five."""
    for cwe in finding.cwe:
        num = int(cwe.split("-", 1)[1])
        if num in CWE_TO_CLASS:
            return CWE_TO_CLASS[num]
    return None


def _code_slice(app_root: Path, rel_file: str, start: int, end: int, window: int) -> str:
    path = app_root / "app" / rel_file
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    lo = max(0, start - 1 - window)
    hi = min(len(lines), end + window)
    return "\n".join(lines[lo:hi])


def _representative(findings: list[Finding]) -> Finding:
    return min(findings, key=lambda f: (f.location.start_line, f.id))


# Express route registration, e.g.  app.get('/reports', function (req, res) {
_ROUTE_RE = re.compile(r"""\.(get|post|put|patch|delete)\(\s*['"]([^'"]+)['"]""", re.IGNORECASE)


def route_for_line(app_root: Path, rel_file: str, line: int) -> tuple[str, str] | None:
    """Return (METHOD, path) of the Express route whose handler encloses ``line``, else None.

    The sink line sits inside a handler, so the route is the last ``app.<method>('<path>', ...)``
    registration at or before that line in the same file. This is deterministic and general for the
    Express apps the executor supports; it makes no assumption specific to any one benchmark item.
    """
    path = app_root / "app" / rel_file
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    best: tuple[str, str] | None = None
    for i, text in enumerate(lines, start=1):
        if i > line:
            break
        m = _ROUTE_RE.search(text)
        if m:
            best = (m.group(1).upper(), m.group(2))
    return best


def _attack_targets_alert_route(
    plan: AttackPlan, app_root: Path, rel_file: str, line: int
) -> str | None:
    """None if every attack step targets the alert's route; otherwise a reason string.

    Setup and control steps may hit other routes (a control often compares a benign route); only
    the attack steps, which carry the proof, are bound to the route that holds the alert line.
    """
    route = route_for_line(app_root, rel_file, line)
    if route is None:
        return f"could not determine the route for the alert at {rel_file}:{line}"
    _method, path = route
    for step in plan.steps:
        if step.role is StepRole.ATTACK and step.path != path:
            return (
                f"attack step targets {step.path!r} but the alert is in route {path!r} "
                f"({rel_file}:{line}); evidence must come from the alert's route"
            )
    return None


def _make_plan_adapter(
    plan_source: str,
    *,
    model_id: str,
    budget: RunBudget,
    recording: Path | None,
) -> ModelAdapter | None:
    if plan_source == "file":
        return None
    if plan_source == "recording":
        if recording is None:
            raise VerifyError("plan source 'recording' needs --recording")
        responder = RecordingResponder.from_file(str(recording))
        return ModelAdapter(model_id, responder, budget=budget, max_output_tokens=LIVE_MAX_TOKENS)
    if plan_source == "live":
        return ModelAdapter(
            model_id,
            LiveResponder(model_id),
            budget=budget,
            require_pricing=True,
            max_output_tokens=LIVE_MAX_TOKENS,
        )
    if plan_source == "fake":  # offline tests only
        return ModelAdapter(model_id, FakeResponder({}), budget=budget)
    raise VerifyError(f"unknown plan source {plan_source!r}")


def _verification(result_row: Mapping[str, Any], run_id: str, evidence_dir: Path) -> Verification:
    exploited = result_row["exploited"]
    if exploited is True:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        path = evidence_dir / f"{result_row['finding_id']}.json"
        path.write_text(json.dumps(result_row, indent=2) + "\n", encoding="utf-8")
        return Verification(
            result=VerificationResult.EXPLOITABLE,
            evidence_path=str(path),
            sandbox_run_id=run_id,
        )
    if exploited is False:
        return Verification(result=VerificationResult.NOT_REPRODUCED, sandbox_run_id=run_id)
    return Verification(result=VerificationResult.NOT_ATTEMPTED)


def run_pipeline(
    sarif_path: str | Path,
    app_root: str | Path,
    ground_truth: str | Path | None,
    out_dir: str | Path,
    *,
    plan_source: str,
    split: str,
    plans_file: str | Path | None = None,
    sentinels_file: str | Path | None = None,
    sentinel: str | None = None,
    recording: str | Path | None = None,
    baseline_source: str = "none",
    baseline_recording: str | Path | None = None,
    model_id: str = DEFAULT_MODEL,
    budget_usd: float = 5.0,
    max_attempts: int = 3,
    line_tolerance: int = 2,
    window: int = 80,
    app_context: str | None = None,
    strip_prefix: str = "/src",  # the container scan root used by the Semgrep runner
    docker_dir: Path | None = None,
    verifier: Verifier | None = None,
    opinion_responder: Any = None,
) -> dict[str, Any]:
    """Run the whole pipeline over one corpus and write the report. Needs Docker (default sandbox).

    ``verifier`` and ``opinion_responder`` are injection points for offline tests; leave them None
    in real runs.
    """
    app_root = Path(app_root)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    parsed = parse_sarif(Path(sarif_path), strip_prefixes=(strip_prefix,))
    log = AuditLog(out / "audit.jsonl")
    findings = normalize_findings(parsed.findings, log=log)
    gt = load_ground_truth(ground_truth) if ground_truth is not None else None
    labels = {i.id: i.label.value for i in gt.items} if gt is not None else {}

    live = [f for f in findings if f.duplicate_of is None]
    prepared = [(f, normalize_path(f.location.file)) for f in live]
    assigned = _assign(gt.items, prepared, line_tolerance, strict=False) if gt is not None else {}

    # finding.id -> the labelled item it matched. Used for the label and for fixture/sentinel
    # lookup, which are keyed by item id in the hand-written plans file.
    fid_to_item: dict[str, str] = {}
    if gt is not None:
        for item in gt.items:
            for f in assigned[item.id]:
                fid_to_item.setdefault(f.id, item.id)

    # Sentinels are harness config (a secret the model never sees), loaded even for model plans.
    sentinels: dict[str, str | None] = {}
    fixture_plans: dict[str, tuple[AttackPlan, str | None]] = {}
    sfile = sentinels_file or plans_file
    if sfile is not None:
        for plan, sentinel_value in load_plans(sfile):
            fixture_plans[plan.finding_id] = (plan, sentinel_value)
            sentinels[plan.finding_id] = sentinel_value

    app_ctx = BENCHMARK_APP_CONTEXT if app_context is None else app_context
    calls_sink = out / "llm-calls.jsonl"

    budget = RunBudget(budget_usd)
    adapter = _make_plan_adapter(plan_source, model_id=model_id, budget=budget, recording=recording)
    if adapter is not None:
        adapter.responder = TeeResponder(adapter.responder, str(out / "plan-calls.jsonl"), "plan")
    opinion = None
    if opinion_responder is not None:  # offline tests
        opinion = OpinionAdapter(model_id, opinion_responder, budget=budget)
    elif baseline_source == "recording" or baseline_recording is not None:
        if baseline_recording is None:
            raise VerifyError("baseline source 'recording' needs --baseline-recording")
        opinion = OpinionAdapter(
            model_id,
            RecordingResponder.from_file(str(baseline_recording)),
            budget=budget,
            max_output_tokens=LIVE_MAX_TOKENS,
        )
    elif baseline_source == "live":
        opinion = OpinionAdapter(
            model_id,
            LiveResponder(model_id),
            budget=budget,
            require_pricing=True,
            max_output_tokens=LIVE_MAX_TOKENS,
        )
    elif baseline_source != "none":
        raise VerifyError(f"unknown baseline source {baseline_source!r}")
    if opinion is not None:
        opinion.responder = TeeResponder(
            opinion.responder, str(out / "opinion-calls.jsonl"), "opinion"
        )

    run_id = uuid.uuid4().hex
    scored_results: list[dict[str, Any]] = []  # labelled alert units (scored when GT is present)
    unmatched_results: list[
        dict[str, Any]
    ] = []  # alerts with no matching label (listed, not scored)
    baseline: dict[str, bool] = {}
    llm_calls: list[dict[str, Any]] = []

    # Build alert units. A labelled unit is one per matched ground-truth item (its representative
    # finding), keyed by the item id, and is scored exactly as before. Every live alert not matched
    # to a label is its own unit keyed by the alert id: without ground truth these are all the
    # units (status only, no score); with ground truth they are listed under unmatched_alerts.
    # Each tuple is (unit_id, class, slice, rep, is_labeled).
    units: list[tuple[str, AttackClass | None, str, Finding, bool]] = []
    if gt is not None:
        for item in gt.items:
            hits = assigned[item.id]
            if not hits:
                continue  # scanner missed this item; reported separately, not an alert unit
            rep = _representative(hits)
            slice_text = _code_slice(
                app_root, rep.location.file, rep.location.start_line, rep.location.end_line, window
            )
            units.append((item.id, classify(rep), slice_text, rep, True))
    for f in live:
        if f.id in fid_to_item:
            continue  # already covered by its labelled item unit above
        slice_text = _code_slice(
            app_root, f.location.file, f.location.start_line, f.location.end_line, window
        )
        units.append((f.id, classify(f), slice_text, f, False))

    verifier_cm: Any
    if verifier is not None:
        verifier_cm = nullcontext(verifier)
    else:
        from triagent.verify.executor import SandboxVerifier  # Docker only, lazy

        verifier_cm = SandboxVerifier(app_root, docker_dir)

    with verifier_cm as vr:
        for unit_id, klass, slice_text, rep, is_labeled in units:
            bucket = scored_results if is_labeled else unmatched_results
            if klass is None:
                bucket.append(
                    {
                        "finding_id": unit_id,
                        "attack_class": "unknown",
                        "exploited": None,
                        "evidence": "",
                        "error": f"alert CWE {rep.cwe} outside the five MVP classes",
                        "matched_alert": rep.id,
                        "attempts": 0,
                    }
                )
                continue
            plan, attempts, perr = _obtain_plan(
                plan_source,
                unit_id,
                klass,
                slice_text,
                adapter,
                fixture_plans,
                max_attempts,
                llm_calls,
                app_ctx,
                calls_sink,
                f"{rep.location.file}:{rep.location.start_line}",
            )
            if is_labeled and opinion is not None:
                verdict, call = opinion.judge(unit_id, klass.value, slice_text, app_ctx)
                _record_call(call, llm_calls, calls_sink)
                baseline[unit_id] = verdict in POSITIVE if verdict is not None else False
            if plan is None:
                bucket.append(
                    {
                        "finding_id": unit_id,
                        "attack_class": klass.value,
                        "exploited": None,
                        "evidence": "",
                        "error": perr or "no valid plan",
                        "matched_alert": rep.id,
                        "attempts": attempts,
                    }
                )
                continue
            # Bind the attack to the alert: every attack step must target the route that contains
            # the alert's sink line, so the evidence cannot come from a different, vulnerable route
            # in the same file (that is what mislabelled BM-107 in the first live run). If the route
            # cannot be determined, the result is not exploitable with a clear reason.
            bind_err = _attack_targets_alert_route(
                plan, app_root, rep.location.file, rep.location.start_line
            )
            if bind_err is not None:
                bucket.append(
                    {
                        "finding_id": unit_id,
                        "attack_class": klass.value,
                        "exploited": None,
                        "evidence": "",
                        "error": bind_err,
                        "matched_alert": rep.id,
                        "attempts": attempts,
                    }
                )
                continue
            row = vr.verify(plan, sentinel=sentinels.get(unit_id) or sentinel)
            row["finding_id"] = unit_id
            row["matched_alert"] = rep.id
            row["attempts"] = attempts
            bucket.append(row)

    for row in (*scored_results, *unmatched_results):
        row["verification"] = _verification(row, run_id, out / "evidence").model_dump(mode="json")

    if gt is not None:
        scored = score(
            scored_results,
            {r["finding_id"]: labels[r["finding_id"]] for r in scored_results},
            baseline or None,
        )
        scanner_missed = sorted(
            i.id for i in gt.items if i.label is Label.TP and not assigned[i.id]
        )
        primary, extra = scored_results, unmatched_results
    else:
        scored = None
        scanner_missed = []
        primary, extra = unmatched_results, []
    _build_cassette(out / "plan-calls.jsonl", out / "plan-cassette.json")
    _build_cassette(out / "opinion-calls.jsonl", out / "opinion-cassette.json")
    uses_model = plan_source in ("recording", "live") or baseline_source in ("recording", "live")
    report = {
        "split": split,
        "corpus": str(app_root),
        "plan_source": plan_source,
        "baseline_source": baseline_source,
        "model_id": model_id if uses_model else None,
        "prompt_id": PROMPT_ID,
        "prompt_hash": hashlib.sha256(PROMPT_TEMPLATE.encode("utf-8")).hexdigest(),
        "run_id": run_id,
        "cost": {
            "usd_spent": round(budget.spent_usd, 6),
            "budget_usd": budget_usd,
            "calls": len(llm_calls),
        },
        "has_ground_truth": gt is not None,
        "alert_units": len(primary),
        "results": primary,
        "unmatched_alerts": extra,
        "score": scored,
        "scanner_missed_tp": scanner_missed,
        "llm_calls_log": str(calls_sink),
        "note": (
            "With ground truth, alert units are scanner alerts matched to a labelled item and "
            "scored; alerts matching no label are listed under unmatched_alerts, not dropped and "
            "not scored; scanner_missed_tp are vulnerable items no alert covered. Without ground "
            "truth, every unique alert is a unit with a status (exploitable, not_reproduced or "
            "not_attempted) and there is no score."
        ),
    }
    (out / "pipeline-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def _build_cassette(jsonl_path: Path, cassette_path: Path) -> None:
    """Assemble a {"responses": [...]} cassette from the JSONL, for later --recording replay."""
    if not jsonl_path.exists():
        return
    responses = []
    for line in jsonl_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            responses.append(json.loads(line))
    cassette_path.write_text(
        json.dumps({"responses": responses}, indent=2) + "\n", encoding="utf-8"
    )


def _record_call(call: Any, llm_calls: list[dict[str, Any]], sink: Path) -> None:
    """Keep the LlmCall in memory and append it to the durable sink immediately (crash-safe)."""
    row = call.model_dump(mode="json")
    llm_calls.append(row)
    with sink.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(row) + "\n")


def _obtain_plan(
    plan_source: str,
    item_id: str,
    klass: AttackClass,
    slice_text: str,
    adapter: ModelAdapter | None,
    fixture_plans: Mapping[str, tuple[AttackPlan, str | None]],
    max_attempts: int,
    llm_calls: list[dict[str, Any]],
    app_context: str,
    calls_sink: Path,
    alert_location: str = "",
) -> tuple[AttackPlan | None, int, str | None]:
    if plan_source == "file":
        pair = fixture_plans.get(item_id)
        if pair is None:
            return None, 0, "no hand-written plan for this item"
        return pair[0], 0, None
    assert adapter is not None
    last_err: str | None = None
    for attempt in range(1, max_attempts + 1):
        plan, call = adapter.propose(item_id, klass.value, slice_text, app_context, alert_location)
        _record_call(call, llm_calls, calls_sink)
        if plan is not None:
            return plan, attempt, None
        last_err = call.error
        if call.params.get("refused") or call.params.get("no_retry"):
            break  # budget/pricing refusal, model refusal or max_tokens: a retry will not help
    return None, max_attempts, last_err


def summarize(report: Mapping[str, Any]) -> list[str]:
    """One line per alert unit plus a count line, for the CLI."""
    out = []
    verdicts = {True: "exploitable", False: "not_reproduced", None: "not_attempted"}

    def _line(r: Mapping[str, Any]) -> str:
        return (
            f"{r['finding_id']:<8} {r['attack_class']:<18} {verdicts[r['exploited']]:<15} "
            f"{(r.get('evidence') or r.get('error') or '')[:60]}"
        )

    for r in report["results"]:
        out.append(_line(r))
    for r in report.get("unmatched_alerts", []):
        out.append("unmatched " + _line(r))

    scored = report.get("score")
    if scored is None:
        # No ground truth: statuses only, no score.
        counts: dict[str, int] = {"exploitable": 0, "not_reproduced": 0, "not_attempted": 0}
        for r in report["results"]:
            counts[verdicts[r["exploited"]]] += 1
        out.append(
            f"[{report['split']}] alerts={report['alert_units']} "
            f"exploitable={counts['exploitable']} not_reproduced={counts['not_reproduced']} "
            f"not_attempted={counts['not_attempted']} (no ground truth, no score)"
        )
        return out

    c = scored["counts"]
    out.append(
        f"[{report['split']}] units={report['alert_units']} tp={c['tp']} fp={c['fp']} "
        f"tn={c['tn']} fn={c['fn']} errors={c['errors']}; scanner missed "
        f"{len(report['scanner_missed_tp'])} vulnerable item(s); "
        f"{len(report.get('unmatched_alerts', []))} unmatched alert(s)"
    )
    acc = scored["accuracy"]
    if acc["point"] is not None:
        out.append(
            f"verifier accuracy {acc['point']:.3f} (Wilson {acc['low']:.3f}-{acc['high']:.3f})"
        )
    mc = scored.get("mcnemar_vs_baseline")
    if mc is not None:
        out.append(
            f"vs opinion baseline (McNemar): verifier_only={mc['verifier_only']} "
            f"baseline_only={mc['baseline_only']} p={mc['p_value']:.3f}"
        )
    return out


__all__ = ["run_pipeline", "classify", "summarize", "DEFAULT_MODEL", "wilson"]
