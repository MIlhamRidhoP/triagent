# triagent

Turn noisy SAST alerts into triaged, evidence-backed findings with tested fixes, inside your CI/CD pipeline.

> Status: early development. The specification and build plan are in [`SPEC.md`](SPEC.md) and [`PLAN.md`](PLAN.md).

## Why

Static analysis tools report many alerts, most of them noise, and none of them answer the questions a developer actually has: can this be exploited, through which path, and how do I fix it. triagent sits next to your scanner and answers those questions. The LLM augments the scanner. It does not replace it, and it never silently drops a finding.

## How it works

```
scanner (SARIF) -> normalize/dedup -> context slice + redaction
  -> multi-model triage -> sandbox verification -> tested patch proposal
  -> PR comments, SARIF, dashboard
```

Design principles:

- **Findings are never deleted automatically.** Model verdicts are annotations. Only a human or an explicit, logged rule can suppress.
- **The LLM proposes, evidence decides.** "Verified" comes from executing a proof of concept in an isolated sandbox, not from a model's opinion.
- **Measured, not assumed.** A reproducible benchmark with PoC-verified ground truth reports precision, recall, F1, false positive rate, true positive retention per category, cost and latency.
- **Untrusted input.** Analyzed code is data. Context is redacted before it reaches a model.

## What works today

The MVP runs this pipeline end to end for five vulnerability classes (reflected and stored XSS,
SQL injection, path traversal, OS command injection, open redirect):

- **Ingest and dedup** Semgrep SARIF into normalized findings (`triagent ingest`).
- **Benchmark** two intentionally vulnerable Express apps with PoC-verified ground truth, run only
  inside a hardened, no-egress Docker sandbox (`triagent benchmark ...`).
- **Sandbox verification** (`triagent verify`). An attack plan (a list of HTTP requests, never a
  script) is filled with nonces the plan's author cannot predict, run against the target in the
  sandbox, and judged by a deterministic per-class oracle. A finding is marked `exploitable` only
  on that evidence, never on a model's opinion.
- **Full pipeline in one command** (`triagent verify pipeline`): Semgrep SARIF, ingest and dedup,
  code window around each alert, redaction, plan, sandbox, oracle, scored report. The plan source
  is chosen explicitly: hand-written fixtures, a recorded cassette, or a live model. An alert the
  pipeline cannot plan for, or whose plan the sandbox cannot reproduce, is kept as `not_attempted`
  or `not_reproduced` and (when its label is vulnerable) counted as a false negative.
- **Single-model adapter and an LLM-opinion baseline**, both with context redaction, a whole-run
  budget checked before each call, and a recording mode. Live calls are refused while offline; the
  automated tests use fake and recorded responses.

### What the pilot numbers do and do not show

Running `triagent verify run` with **hand-written** attack plans against the ledger-bench pilot
(six vulnerable items, six traps) makes the oracles return `exploitable` for all six vulnerable and
`not_reproduced` for all six traps. This tests the sandbox and the oracles only. It does **not**
measure any model's ability to write a plan: no model call has been made yet. The labels of both
benchmark apps are PoC-backed but **have not yet been checked by a second person** (O-10). A live,
model-sourced run (and the opinion baseline it is compared against with McNemar) is wired but
unrun, because it needs a paid API; the model, call count and estimated cost are reported before
any such run. To make that one paid run, install the live extra (`pip install -e .[live]`, which
pins the `anthropic` SDK) and run [`scripts/run-live.ps1`](scripts/run-live.ps1): it asks for an
API key without echoing it, sets it for that process only, holds the dev and test splits to a
combined spend cap, and persists every raw model response and call record to disk so a crash cannot
lose a paid run.

### What target applications the pipeline can verify

The sandbox executor and the token resolver are written for the two benchmark apps in this repo
([`benchmark/`](benchmark) = fieldnotes-bench, [`benchmark-test/`](benchmark-test) = ledger-bench).

> Note: after the first paid run, ledger-bench (benchmark-test) has been seen by the model, so it is
> no longer an unseen test set. Any further held-out evaluation needs a new target application.

A target app works end to end only when it matches what they assume:

- **Layout.** The app lives under `<app-root>/app`, is a Node/Express service that `npm start`
  launches on port 3000, and is brought up by the sandbox stack in
  [`benchmark/verify/`](benchmark/verify) (`docker-compose`, `internal: true`, no egress).
- **Login.** Authentication is `POST /login` with a JSON body `{"username", "password"}` returning
  `{"token"}`; the password is `username + "-pw"` and the user `alice` is seeded. The plan runner
  resolves `{{TOKEN:alice}}` by logging in and substituting a real bearer token. An app with a
  different login shape needs a change to [`run-plan.js`](benchmark/verify/run-plan.js).
- **Sentinel (path traversal only).** The oracle needs one secret string that lives outside the
  public directory. Give it with `--sentinels <file>` (the hand-written plans file carries one per
  item), or, when there is no labelled plans file, pass a single `--sentinel <value>` that the
  pipeline applies to every path-traversal unit.
- **Ground truth is optional.** With `--ground-truth <file>` the pipeline scores each matched alert
  and lists alerts that match no label under `unmatched_alerts` (they are verified, not dropped,
  not scored). Omit `--ground-truth` to triage an app with no labels at all: every unique alert
  after dedup becomes a unit keyed by its alert id and gets a status (`exploitable`,
  `not_reproduced` or `not_attempted`), with no score.

An arbitrary Express app is **not** supported yet: a different port, start command, login flow, or
project layout will not run until the executor and the runner are generalized (tracked in
[`PLAN.md`](PLAN.md)). The five supported vulnerability classes are XSS, SQL injection, path
traversal, command injection and open redirect.

Not built yet, and tracked in [`PLAN.md`](PLAN.md) as deferred: multi-provider triage, tree-sitter
context slicing, the GitHub Action and PR comments, automated fixes, the dashboard, SonarCloud and
CodeQL adapters, and TypeScript support.

## Roadmap

See [`PLAN.md`](PLAN.md) for the phased plan and what the MVP deferred.

## Development

Prerequisites: Git, `jq`, Python 3.12, Node.js (for the benchmark app), Docker (from the sandbox phase onward). On Windows use Git Bash or WSL.

```bash
git clone https://github.com/MIlhamRidhoP/triagent.git
cd triagent
bash scripts/setup.sh          # git hooks, permissions, identity check
bash scripts/install-guard.sh  # optional: weekly quota guard for Claude Code
bash scripts/guard-selftest.sh
```

Contributor and agent workflow rules are in [`CLAUDE.md`](CLAUDE.md).

## Literature

Design decisions trace back to published work, summarized in [`docs/literature/`](docs/literature/INDEX.md) (the PDFs themselves are not distributed) and mapped in [`docs/DESIGN-TRACE.md`](docs/DESIGN-TRACE.md).

## License

Not chosen yet. Until a license is added, all rights are reserved.
