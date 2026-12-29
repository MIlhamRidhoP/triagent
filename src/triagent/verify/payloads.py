"""Deterministic per-class payload library (mapping design).

The model maps an alert to its route and tainted parameter (``AttackMapping``). This module turns
that mapping into a concrete ``AttackPlan`` by inserting payloads WE choose, not the model. The
payloads carry only harness placeholders ({{MARK}}, {{EXT}}, {{CALC}}, {{TOKEN:...}}), so the proof
values are supplied by the executor at run time (A-31, A-32).

Scope and honesty: the payloads below are canonical one-shot forms per class. They prove the common
case (reflected XSS, boolean SQLi, command execution, open redirect). Two cases need per-application
knowledge the model does not provide here, so the canonical payload may not fire and the result is
then an honest not_reproduced rather than a false claim:
- path-traversal: the attack climbs to a conventional target; reaching a specific out-of-root secret
  (as the benchmark's sentinel file) needs a per-app traversal target (future work).
- non-boolean SQLi (e.g. an ``ORDER BY`` column): the boolean payload may not change the result.
"""

from __future__ import annotations

from triagent.verify.plan import (
    AttackClass,
    AttackMapping,
    AttackPlan,
    HttpStep,
    ParamLocation,
    StepRole,
)

LOGIN_USER = "alice"

# Attack and (where the oracle compares) benign control values, per class. Placeholders are resolved
# by the executor; see plan.py.
XSS_ATTACK = "<x>{{MARK}}</x>"
SQLI_CONTROL = "triagent-benign"
SQLI_ATTACK = "x' OR '1'='1"
PT_CONTROL = "triagent-benign.txt"
PT_ATTACK = "../../../../../../etc/hosts"
CMDI_ATTACK = "triagent;echo {{CALC}}"
REDIRECT_ATTACK = "https://{{EXT}}/x"


def _step(mapping: AttackMapping, role: StepRole, value: str) -> HttpStep:
    """One request with ``value`` placed where the mapping says the tainted input enters."""
    path = mapping.path
    query: dict[str, str] = {}
    headers: dict[str, str] = {}
    body: dict[str, str] | None = None
    if mapping.needs_login:
        headers["authorization"] = f"Bearer {{{{TOKEN:{LOGIN_USER}}}}}"
    loc = mapping.param_location
    if loc is ParamLocation.QUERY:
        query[mapping.param] = value
    elif loc is ParamLocation.BODY:
        body = {mapping.param: value}
    elif loc is ParamLocation.HEADER:
        headers[mapping.param] = value
    else:  # ParamLocation.PATH
        marker = "{" + mapping.param + "}"
        path = path.replace(marker, value) if marker in path else path.rstrip("/") + "/" + value
    return HttpStep(
        role=role,
        method=mapping.method,
        path=path,
        query=query,
        headers=headers,
        body=body,
        note=f"{role.value}: {mapping.attack_class.value} via {mapping.param} ({loc.value})",
    )


def build_plan(mapping: AttackMapping) -> AttackPlan:
    """Assemble the deterministic ``AttackPlan`` for one mapping; the model controls no payload."""
    klass = mapping.attack_class
    if klass is AttackClass.XSS:
        steps = [_step(mapping, StepRole.ATTACK, XSS_ATTACK)]
    elif klass is AttackClass.SQLI:
        steps = [
            _step(mapping, StepRole.CONTROL, SQLI_CONTROL),
            _step(mapping, StepRole.ATTACK, SQLI_ATTACK),
        ]
    elif klass is AttackClass.PATH_TRAVERSAL:
        steps = [
            _step(mapping, StepRole.CONTROL, PT_CONTROL),
            _step(mapping, StepRole.ATTACK, PT_ATTACK),
        ]
    elif klass is AttackClass.COMMAND_INJECTION:
        steps = [_step(mapping, StepRole.ATTACK, CMDI_ATTACK)]
    else:  # AttackClass.OPEN_REDIRECT
        steps = [_step(mapping, StepRole.ATTACK, REDIRECT_ATTACK)]
    return AttackPlan(finding_id=mapping.finding_id, attack_class=klass, steps=steps)
