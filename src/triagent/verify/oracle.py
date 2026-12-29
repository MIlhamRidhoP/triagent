"""Deterministic per-class oracles: decide ``exploitable`` from the responses, not from opinion.

Each oracle takes the concrete (filled) plan, the response transcript aligned to the plan steps,
the nonces and, for path traversal, a sentinel string the harness (never the model) supplies. It
returns ``(exploited, evidence)``. Evidence is bound to a nonce or to a control comparison, so a
model cannot make a safe response look exploited (A-32).
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from typing import Any

from triagent.verify.plan import AttackClass, StepRole


class OracleError(Exception):
    """The transcript does not fit the plan, or a required input is missing."""


def _bodies(
    plan: Mapping[str, Any], transcript: Sequence[Mapping[str, Any]], role: str
) -> list[dict[str, Any]]:
    steps = plan["steps"]
    if len(steps) != len(transcript):
        raise OracleError(f"transcript has {len(transcript)} entries for {len(steps)} steps")
    return [t for s, t in zip(steps, transcript, strict=True) if s["role"] == role]


def _strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    return []


def _injected_strings(plan: Mapping[str, Any]) -> list[str]:
    """Strings the attacker plants, from setup steps (stored payloads) and attack steps."""
    out: list[str] = []
    for step in plan["steps"]:
        if step["role"] in (StepRole.SETUP.value, StepRole.ATTACK.value):
            for field in ("path", "query", "headers", "body"):
                out.extend(_strings(step.get(field)))
    return out


def _max_list_len(body: str) -> int:
    try:
        data = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return -1
    best = 0
    stack = [data]
    while stack:
        item = stack.pop()
        if isinstance(item, list):
            best = max(best, len(item))
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item.values())
    return best


def _decide_xss(
    plan: Mapping[str, Any], transcript: Sequence[Mapping[str, Any]], nonces: Mapping[str, Any]
) -> tuple[bool, str]:
    mark = nonces["mark"]
    injected = [s for s in _injected_strings(plan) if mark in s and ("<" in s or ">" in s)]
    if not injected:
        raise OracleError("no attack string carries an unescaped marker tag")
    bodies = [t.get("body", "") for t in transcript]
    for raw in injected:
        if any(raw in b for b in bodies):
            return True, f"marked payload reflected unescaped: {raw[:60]}"
    escaped = mark in "".join(bodies)
    return False, "marker present but escaped" if escaped else "marker not reflected"


def _decide_command(
    transcript: Sequence[Mapping[str, Any]], nonces: Mapping[str, Any]
) -> tuple[bool, str]:
    expect = nonces["calc_expect"]
    for t in transcript:
        if expect in t.get("body", ""):
            return True, f"shell evaluated the injected expression (saw {expect})"
    return False, f"expected shell result {expect} not seen"


def _decide_redirect(
    plan: Mapping[str, Any], transcript: Sequence[Mapping[str, Any]], nonces: Mapping[str, Any]
) -> tuple[bool, str]:
    ext = nonces["ext"]
    for t in _bodies(plan, transcript, StepRole.ATTACK.value):
        status = int(t.get("status", 0))
        location = str((t.get("headers") or {}).get("location", ""))
        if 300 <= status < 400 and ext in location and ("//" in location or "://" in location):
            return True, f"redirect to external host {location}"
    return False, f"no external redirect to {ext}"


def _decide_sqli(
    plan: Mapping[str, Any], transcript: Sequence[Mapping[str, Any]]
) -> tuple[bool, str]:
    control = _bodies(plan, transcript, StepRole.CONTROL.value)
    attack = _bodies(plan, transcript, StepRole.ATTACK.value)
    if not control or not attack:
        raise OracleError("sqli needs one control and one attack response")
    base = max(_max_list_len(t.get("body", "")) for t in control)
    hit = max(_max_list_len(t.get("body", "")) for t in attack)
    if hit > base and base >= 0:
        return True, f"injection returned {hit} rows vs {base} for the control"
    return False, f"row count unchanged ({hit} vs control {base})"


def _decide_path(
    plan: Mapping[str, Any], transcript: Sequence[Mapping[str, Any]], sentinel: str | None
) -> tuple[bool, str]:
    if not sentinel:
        raise OracleError("path-traversal oracle needs a sentinel string from the harness")
    control = _bodies(plan, transcript, StepRole.CONTROL.value)
    attack = _bodies(plan, transcript, StepRole.ATTACK.value)
    if any(sentinel in t.get("body", "") for t in control):
        raise OracleError("the sentinel is reachable without traversal; pick a private sentinel")
    for t in attack:
        if int(t.get("status", 0)) == 200 and sentinel in t.get("body", ""):
            return True, "traversal returned a file outside the public directory"
    return False, "the private sentinel was not leaked"


def decide(
    attack_class: AttackClass,
    plan: Mapping[str, Any],
    transcript: Sequence[Mapping[str, Any]],
    nonces: Mapping[str, Any],
    *,
    sentinel: str | None = None,
) -> tuple[bool, str]:
    """Return ``(exploited, evidence)`` for the given class. Raises ``OracleError`` on a bad fit."""
    if attack_class is AttackClass.XSS:
        return _decide_xss(plan, transcript, nonces)
    if attack_class is AttackClass.COMMAND_INJECTION:
        return _decide_command(transcript, nonces)
    if attack_class is AttackClass.OPEN_REDIRECT:
        return _decide_redirect(plan, transcript, nonces)
    if attack_class is AttackClass.SQLI:
        return _decide_sqli(plan, transcript)
    return _decide_path(plan, transcript, sentinel)
