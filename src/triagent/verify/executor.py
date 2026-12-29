"""Run an attack plan in the hardened benchmark sandbox and judge it with the oracle (I-08).

This module needs Docker and is never exercised by the offline test suite. The pure parts it
leans on (plan filling, the oracles) are tested directly with fixtures.
"""

from __future__ import annotations

import json
import shutil
import tempfile
from pathlib import Path
from types import TracebackType
from typing import Any

from triagent.benchmark.poc import REPO_BENCHMARK, BenchStack, DockerError
from triagent.verify.oracle import OracleError, decide
from triagent.verify.plan import AttackClass, AttackPlan, Nonces, fill_plan, new_nonces

RUN_PLAN_JS = REPO_BENCHMARK / "verify" / "run-plan.js"


def _last_json(text: str) -> dict[str, Any] | None:
    for line in reversed(text.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict):
                return data
    return None


class SandboxVerifier:
    """Start the sandbox once, then verify one plan at a time against a fresh app each time."""

    def __init__(self, app_root: Path, docker_dir: Path | None = None) -> None:
        self.app_root = Path(app_root).resolve()
        self.docker_dir = docker_dir
        self._tmp: Path | None = None
        self._stack: BenchStack | None = None

    def __enter__(self) -> SandboxVerifier:
        if not RUN_PLAN_JS.is_file():
            raise DockerError(f"missing attack-plan runner: {RUN_PLAN_JS}")
        self._tmp = Path(tempfile.mkdtemp(prefix="tgverify"))
        shutil.copy(RUN_PLAN_JS, self._tmp / "run-plan.js")
        src_internal = self.app_root / "poc" / "internal-service.js"
        if src_internal.is_file():
            shutil.copy(src_internal, self._tmp / "internal-service.js")
        else:
            (self._tmp / "internal-service.js").write_text(
                "'use strict';\nrequire('http').createServer(function(q,r){r.statusCode=404;"
                "r.end('no');}).listen(8081,'0.0.0.0');\n",
                encoding="utf-8",
            )
        self._stack = BenchStack(self.app_root, self.docker_dir, poc_dir=self._tmp)
        self._stack.__enter__()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._stack is not None:
            self._stack.__exit__(exc_type, exc, tb)
        if self._tmp is not None:
            shutil.rmtree(self._tmp, ignore_errors=True)

    def verify(self, plan: AttackPlan, *, sentinel: str | None = None) -> dict[str, Any]:
        """Fill the plan, run it against a fresh app, and return the oracle outcome."""
        if self._stack is None or self._tmp is None:
            raise DockerError("verifier is not started")
        nonces = new_nonces()
        concrete = fill_plan(plan, nonces)
        (self._tmp / "plan.json").write_text(
            json.dumps(concrete, indent=2) + "\n", encoding="utf-8"
        )
        self._stack.restart_app()
        proc = self._stack.run_in_poc("node", "/poc/run-plan.js", "/poc/plan.json")
        transcript_doc = _last_json(proc.stdout)
        if proc.returncode != 0 or transcript_doc is None:
            return {
                "finding_id": plan.finding_id,
                "attack_class": plan.attack_class.value,
                "exploited": None,
                "evidence": "",
                "error": (proc.stderr or proc.stdout)[-300:].strip() or "runner failed",
            }
        transcript = transcript_doc.get("steps", [])
        try:
            exploited, evidence = decide(
                AttackClass(plan.attack_class),
                concrete,
                transcript,
                nonces.model_dump(),
                sentinel=sentinel,
            )
        except OracleError as exc:
            return {
                "finding_id": plan.finding_id,
                "attack_class": plan.attack_class.value,
                "exploited": None,
                "evidence": "",
                "error": str(exc),
            }
        return {
            "finding_id": plan.finding_id,
            "attack_class": plan.attack_class.value,
            "exploited": exploited,
            "evidence": evidence,
            "error": "",
        }


def verify_plans(
    app_root: Path,
    plans: list[tuple[AttackPlan, str | None]],
    docker_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Verify several plans against one app root. Each item is ``(plan, sentinel)``."""
    results: list[dict[str, Any]] = []
    with SandboxVerifier(app_root, docker_dir) as verifier:
        for plan, sentinel in plans:
            results.append(verifier.verify(plan, sentinel=sentinel))
    return results


__all__ = ["SandboxVerifier", "verify_plans", "Nonces"]
