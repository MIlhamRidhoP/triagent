"""Sandbox verification (SPEC G4, invariants I-02, I-08): prove an alert by executing an attack.

The model proposes a declarative attack plan (a list of HTTP requests, never a script). The
executor fills nonces the model cannot predict, runs the plan against the target inside the
hardened benchmark sandbox, and a deterministic per-class oracle decides from the responses.
A finding becomes ``exploitable`` only on oracle evidence, never on model opinion (I-02).
"""

from __future__ import annotations

from triagent.verify.adapter import ModelAdapter, RunBudget
from triagent.verify.oracle import OracleError, decide
from triagent.verify.plan import AttackClass, AttackPlan, HttpStep, PlanError, fill_plan

__all__ = [
    "AttackClass",
    "AttackPlan",
    "HttpStep",
    "PlanError",
    "OracleError",
    "ModelAdapter",
    "RunBudget",
    "decide",
    "fill_plan",
]
