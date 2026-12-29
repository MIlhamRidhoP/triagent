"""Attack plan model and nonce filling.

The model writes an ``AttackPlan``: a small list of HTTP steps, each a plain request, plus a
chosen attack class. It never writes code. Strings in the plan may carry placeholders that only
the executor can resolve, so the model cannot fabricate evidence (A-31, A-32):

- ``{{MARK}}``  a random hex nonce, shared across the plan (reflected-content proof).
- ``{{EXT}}``   a random external host, e.g. ``h<nonce>.example`` (open-redirect proof).
- ``{{CALC}}``  a shell arithmetic expression with random operands whose product carries a random
                suffix, e.g. ``$((5231*6007))7f3`` (command-execution proof).
- ``{{TOKEN:<user>}}``  resolved by the runner inside the sandbox by logging in as ``<user>``.

``{{TOKEN:...}}`` is left in place here and resolved in the sandbox; the others are filled here.
"""

from __future__ import annotations

import re
import secrets
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import Field, StringConstraints, model_validator

from triagent.models import Strict

MAX_STEPS = 6
PLACEHOLDER = re.compile(r"\{\{(MARK|EXT|CALC|TOKEN:[a-z][a-z0-9_-]{0,30})\}\}")


class AttackClass(StrEnum):
    XSS = "xss"
    SQLI = "sqli"
    PATH_TRAVERSAL = "path-traversal"
    COMMAND_INJECTION = "command-injection"
    OPEN_REDIRECT = "open-redirect"


class StepRole(StrEnum):
    SETUP = "setup"  # preparatory request (e.g. store a note); not judged
    CONTROL = "control"  # benign baseline the attack is compared against
    ATTACK = "attack"  # the request that should trigger the weakness


class ParamLocation(StrEnum):
    QUERY = "query"
    BODY = "body"
    HEADER = "header"
    PATH = "path"  # the value is substituted into the route path at a "{param}" marker


class AttackMapping(Strict):
    """What the model is asked for under the mapping design: where the tainted input enters.

    The model only maps the alert to its route and the parameter that reaches the sink; it writes no
    payload and no attack value. The deterministic payload library (``payloads.py``) turns this
    mapping into a concrete ``AttackPlan`` using harness nonces, so the attack content is ours and
    never the model's.
    """

    finding_id: str = Field(min_length=1)
    attack_class: AttackClass
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: Annotated[str, StringConstraints(min_length=1, pattern=r"^/")]
    param: str = Field(min_length=1)
    param_location: ParamLocation
    needs_login: bool = False
    note: str = ""


class HttpStep(Strict):
    role: StepRole
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"]
    path: Annotated[str, StringConstraints(min_length=1, pattern=r"^/")]
    query: dict[str, str] = Field(default_factory=dict)
    headers: dict[str, str] = Field(default_factory=dict)
    body: Any | None = None
    note: str = ""


class PlanError(Exception):
    """An attack plan is malformed or uses an unknown placeholder."""


class AttackPlan(Strict):
    finding_id: str = Field(min_length=1)
    attack_class: AttackClass
    steps: Annotated[list[HttpStep], Field(min_length=1, max_length=MAX_STEPS)]

    @model_validator(mode="after")
    def _check_roles(self) -> AttackPlan:
        if not any(s.role is StepRole.ATTACK for s in self.steps):
            raise ValueError("a plan needs at least one attack step")
        needs_control = self.attack_class in (AttackClass.SQLI, AttackClass.PATH_TRAVERSAL)
        if needs_control and not any(s.role is StepRole.CONTROL for s in self.steps):
            raise ValueError(f"{self.attack_class.value} needs a control step to compare")
        return self


class Nonces(Strict):
    mark: str
    ext: str
    calc_expr: str
    calc_expect: str


def new_nonces() -> Nonces:
    mark = secrets.token_hex(8)
    a = secrets.randbelow(9000) + 1000
    b = secrets.randbelow(9000) + 1000
    suffix = secrets.token_hex(3)
    return Nonces(
        mark=mark,
        ext=f"h{secrets.token_hex(6)}.example",
        calc_expr=f"$(({a}*{b})){suffix}",
        calc_expect=f"{a * b}{suffix}",
    )


def _resolve(value: str, nonces: Nonces) -> str:
    def repl(m: re.Match[str]) -> str:
        token = m.group(1)
        if token == "MARK":
            return nonces.mark
        if token == "EXT":
            return nonces.ext
        if token == "CALC":
            return nonces.calc_expr
        return m.group(0)  # TOKEN:... is resolved in the sandbox runner

    return PLACEHOLDER.sub(repl, value)


def _walk(value: Any, nonces: Nonces) -> Any:
    if isinstance(value, str):
        return _resolve(value, nonces)
    if isinstance(value, list):
        return [_walk(v, nonces) for v in value]
    if isinstance(value, dict):
        return {k: _walk(v, nonces) for k, v in value.items()}
    return value


def fill_plan(plan: AttackPlan, nonces: Nonces) -> dict[str, Any]:
    """Return the concrete plan (a JSON-ready dict) with MARK, EXT and CALC filled in.

    ``{{TOKEN:<user>}}`` is intentionally left for the sandbox runner to resolve.
    """
    raw = plan.model_dump(mode="json")
    steps = [_walk(step, nonces) for step in raw["steps"]]
    return {"finding_id": plan.finding_id, "attack_class": plan.attack_class.value, "steps": steps}
