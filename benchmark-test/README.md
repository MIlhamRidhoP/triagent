# triagent benchmark (test split)

> **INTENTIONALLY VULNERABLE.** `benchmark-test/app` is a deliberately insecure Node.js (Express)
> application. Never run it on an open network, never expose or deploy it, never put real data or
> real credentials near it. The only supported way to run it is
> `triagent benchmark poc --root benchmark-test`, which starts it in hardened containers on an
> internal Docker network with no way out.

This is the held out test corpus (A-33): `../benchmark` is the development split, this one is the
test split. It is a new application written for this project, not a well known vulnerable app, so
it is unlikely to be in any model's training data (D-15, pitfall P3). It reuses the hardened
Docker stack and PoC harness in `../benchmark/docker` and `benchmark-test/poc`.

Scope is the five MVP classes only (K-10): reflected and stored XSS, SQL injection, path
traversal, OS command injection, open redirect, each with at least one true positive and one
false positive trap.

## Labels come from PoCs

`label: tp` means the PoC script exploits the weakness (exit code 0). `label: fp-trap` means the
code looks dangerous to a scanner but is safe: the PoC makes a real attempt and fails (exit code
1). Labels are not produced by an LLM (pitfall P2). The labels in `ground-truth.yaml` are drafted
by the project and confirmed by PoC runs; they have NOT yet been checked by a second person
(O-10).

## Commands

```
triagent benchmark validate --root benchmark-test
triagent benchmark check-names --root benchmark-test
triagent benchmark poc --root benchmark-test --out poc.json
```
