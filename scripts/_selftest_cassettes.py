"""Write fake plan and opinion cassettes for the run-live.ps1 self-test (offline, no network).

Usage:
    python scripts/_selftest_cassettes.py <plans.json> <out-dir> [--empty]

Reads a hand-written plans file (the same format load_plans reads) and writes:
    <out-dir>/plan-cassette.json      one recorded response per plan (replayable by --recording)
    <out-dir>/opinion-cassette.json   one "likely_tp" verdict per plan

With --empty it writes cassettes with no responses, so the self-test can exercise the branch
where the dev split produces no usable plan. The responses are clearly FAKE: zero tokens, a fixed
verdict. This never contacts any model and is only for testing the script's control flow.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Importable both as "scripts/..." and from the repo root; src is on pythonpath in CI and the venv.
from triagent.verify.run import load_plans


def main(argv: list[str]) -> int:
    args = [a for a in argv if not a.startswith("--")]
    empty = "--empty" in argv
    if len(args) != 2:
        print(__doc__)
        return 2
    plans_file, out_dir = args
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)

    plan_responses = []
    opinion_responses = []
    if not empty:
        for plan, _sentinel in load_plans(plans_file):
            # The model path now expects an AttackMapping (route + tainted parameter), not a full
            # plan. Derive a mapping from each hand-written plan's attack step so the self-test
            # replays the same shape the live run would record.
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
            plan_responses.append(
                {
                    "finding_id": plan.finding_id,
                    "text": json.dumps(mapping),
                    "tokens_in": 0,
                    "tokens_out": 0,
                    "status": "ok",
                }
            )
            opinion_responses.append(
                {
                    "finding_id": plan.finding_id,
                    "text": json.dumps({"verdict": "likely_tp"}),
                    "tokens_in": 0,
                    "tokens_out": 0,
                    "status": "ok",
                }
            )

    (out / "plan-cassette.json").write_text(
        json.dumps({"responses": plan_responses}, indent=2) + "\n", encoding="utf-8"
    )
    (out / "opinion-cassette.json").write_text(
        json.dumps({"responses": opinion_responses}, indent=2) + "\n", encoding="utf-8"
    )
    print(
        f"wrote {len(plan_responses)} plan and {len(opinion_responses)} opinion responses to {out}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
