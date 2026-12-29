"""Drive the sandbox verifier over a plans file and, if given ground truth, score it (A-33).

This is the offline-testable orchestration around the Docker executor. ``load_plans`` and
``score`` are pure; ``run_verify`` calls the executor and needs Docker.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from triagent.benchmark.groundtruth import Label, load_ground_truth
from triagent.models import Verification, VerificationResult
from triagent.verify.plan import AttackPlan, PlanError
from triagent.verify.stats import mcnemar_exact, mean_and_spread, wilson

FIVE_CLASSES = ("xss", "sqli", "path-traversal", "command-injection", "open-redirect")


class VerifyError(Exception):
    """The plans file or ground truth could not be used."""


def load_plans(path: str | Path) -> list[tuple[AttackPlan, str | None]]:
    """Read a plans file: ``{"items": [{"sentinel": ..., "plan": {AttackPlan}}]}``."""
    p = Path(path)
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VerifyError(f"cannot read plans {p}: {exc}") from exc
    items = doc.get("items") if isinstance(doc, dict) else None
    if not isinstance(items, list) or not items:
        raise VerifyError("plans file needs a non-empty 'items' list")
    out: list[tuple[AttackPlan, str | None]] = []
    seen: set[str] = set()
    for i, item in enumerate(items):
        try:
            plan = AttackPlan.model_validate(item["plan"])
        except (KeyError, TypeError, ValueError) as exc:
            raise PlanError(f"item {i}: {exc}") from exc
        if plan.finding_id in seen:
            raise PlanError(f"duplicate finding_id {plan.finding_id}")
        seen.add(plan.finding_id)
        out.append((plan, item.get("sentinel")))
    return out


def _result_to_verification(
    result: Mapping[str, Any], run_id: str, evidence_dir: Path
) -> Verification:
    exploited = result["exploited"]
    if exploited is True:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        path = evidence_dir / f"{result['finding_id']}.json"
        path.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
        return Verification(
            result=VerificationResult.EXPLOITABLE,
            evidence_path=str(path),
            sandbox_run_id=run_id,
        )
    if exploited is False:
        return Verification(result=VerificationResult.NOT_REPRODUCED, sandbox_run_id=run_id)
    return Verification(result=VerificationResult.NOT_ATTEMPTED)


def score(
    results: Sequence[Mapping[str, Any]],
    labels: Mapping[str, str],
    baseline: Mapping[str, bool] | None = None,
) -> dict[str, Any]:
    """Score verifier outcomes against labels. ``labels``: finding_id -> 'tp' | 'fp-trap'."""
    tp = fp = tn = fn = errors = 0
    per_class: dict[str, dict[str, int]] = {}
    v_correct: dict[str, bool] = {}
    for r in results:
        fid = r["finding_id"]
        label = labels.get(fid)
        if label is None:
            raise VerifyError(f"no label for {fid}")
        exploited = r["exploited"]
        cls = per_class.setdefault(r["attack_class"], {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
        if exploited is None:
            errors += 1
        if label == Label.TP.value:
            if exploited is True:
                tp += 1
                cls["tp"] += 1
            else:
                fn += 1
                cls["fn"] += 1
            v_correct[fid] = exploited is True
        else:
            if exploited is True:
                fp += 1
                cls["fp"] += 1
            else:
                tn += 1
                cls["tn"] += 1
            v_correct[fid] = exploited is not True
    # Attempted-only view: counts over alerts that got a real sandbox verdict (exploited not None).
    # Refused or not-attempted traps are NOT silently counted as safe here, so a run full of
    # refusals cannot inflate accuracy. not_attempted is broken down by reason for transparency.
    a_tp = a_fp = a_tn = a_fn = 0
    na = {"refusal": 0, "no_plan": 0, "route_unbound": 0, "out_of_class": 0, "other": 0}
    for r in results:
        label = labels[r["finding_id"]]
        exploited = r["exploited"]
        if exploited is None:
            err = (r.get("error") or "").lower()
            if "refusal" in err:
                na["refusal"] += 1
            elif "outside the five mvp" in err:
                na["out_of_class"] += 1
            elif "alert's route" in err or "could not determine the route" in err:
                na["route_unbound"] += 1
            elif "plan" in err:
                na["no_plan"] += 1
            else:
                na["other"] += 1
            continue
        if label == Label.TP.value:
            if exploited is True:
                a_tp += 1
            else:
                a_fn += 1
        elif exploited is True:
            a_fp += 1
        else:
            a_tn += 1
    attempted = a_tp + a_fp + a_tn + a_fn
    report: dict[str, Any] = {
        "counts": {"tp": tp, "fp": fp, "tn": tn, "fn": fn, "errors": errors, "total": len(results)},
        "precision": wilson(tp, tp + fp),
        "recall": wilson(tp, tp + fn),
        "accuracy": wilson(tp + tn, len(results)),
        "per_class": per_class,
        "attempted": {
            "counts": {"tp": a_tp, "fp": a_fp, "tn": a_tn, "fn": a_fn, "total": attempted},
            "precision": wilson(a_tp, a_tp + a_fp),
            "recall": wilson(a_tp, a_tp + a_fn),
            "accuracy": wilson(a_tp + a_tn, attempted),
        },
        "not_attempted": {"total": errors, "by_reason": na},
        "coverage": {
            "attempted": attempted,
            "total": len(results),
            "fraction": round(attempted / len(results), 4) if results else 0.0,
        },
    }
    if baseline is not None:
        v_only = b_only = 0
        for fid, ok in v_correct.items():
            if fid not in baseline:
                continue
            label = labels[fid]
            b_ok = (baseline[fid] is True) == (label == Label.TP.value)
            if ok and not b_ok:
                v_only += 1
            elif b_ok and not ok:
                b_only += 1
        report["mcnemar_vs_baseline"] = mcnemar_exact(v_only, b_only)
    return report


def run_verify(
    app_root: str | Path,
    plans_file: str | Path,
    out_dir: str | Path,
    *,
    ground_truth: str | Path | None = None,
    runs: int = 1,
    docker_dir: Path | None = None,
) -> dict[str, Any]:
    """Run the plans in the sandbox ``runs`` times and write the report. Needs Docker."""
    from triagent.verify.executor import verify_plans  # imported lazily: Docker only

    plans = load_plans(plans_file)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    labels: dict[str, str] = {}
    if ground_truth is not None:
        gt = load_ground_truth(ground_truth)
        labels = {i.id: i.label.value for i in gt.items}

    run_reports: list[dict[str, Any]] = []
    accuracies: list[float] = []
    for _ in range(max(1, runs)):
        run_id = uuid.uuid4().hex
        results = verify_plans(Path(app_root), plans, docker_dir)
        for r in results:
            r["verification"] = _result_to_verification(r, run_id, out / "evidence").model_dump(
                mode="json"
            )
        run_doc: dict[str, Any] = {"run_id": run_id, "results": results}
        if labels:
            scored = score(results, labels)
            run_doc["score"] = scored
            acc = scored["accuracy"]["point"]
            if acc is not None:
                accuracies.append(acc)
        run_reports.append(run_doc)

    report = {
        "app_root": str(app_root),
        "plans_file": str(plans_file),
        "runs": run_reports,
        "stability": mean_and_spread(accuracies) if accuracies else None,
        "classes": list(FIVE_CLASSES),
    }
    (out / "verify-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report
