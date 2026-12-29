#!/usr/bin/env bash
# Gerbang Fase 4 (MVP, bagian OFFLINE): skema rencana serangan, pemeriksa bukti, redaksi, adapter,
# statistik, dan perintah `triagent verify`. Tidak memanggil Docker, model, atau layanan berbayar
# (I-10). Bagian yang butuh Docker ada di phase-4-docker.sh.
#
# Antarmuka yang dikontrakkan:
#   triagent verify check-plans PLANS.json                 kode 0 bila valid
#   triagent verify run --app-root R --plans P --out-dir D [--ground-truth GT] [--runs N]   (Docker)
set -u
cd "$(dirname "${BASH_SOURCE[0]}")/../.." || exit 1

fail=0
ok()  { echo "PASS: $1"; }
bad() { echo "FAIL: $1"; fail=1; }

if [ -n "${PY:-}" ]; then :
elif [ -x .venv/Scripts/python.exe ]; then PY=.venv/Scripts/python.exe
elif [ -x .venv/bin/python ]; then PY=.venv/bin/python
else PY=python; fi
export PYTHONPATH="src${PYTHONPATH:+:$PYTHONPATH}"
export PYTHONIOENCODING=utf-8
export TRIAGENT_OFFLINE=1
tg() { "$PY" -m triagent "$@"; }

# --- schema ---------------------------------------------------------------------------------
[ -f schemas/attack-plan.schema.json ] \
  && ok "skema attack-plan ada" || bad "schemas/attack-plan.schema.json tidak ada"
tg export-schema --check --out schemas >/dev/null 2>&1 \
  && ok "skema cocok dengan model (attack-plan termasuk)" || bad "skema tidak cocok dengan model"

# --- the attack-plan runner exists ----------------------------------------------------------
[ -f benchmark/verify/run-plan.js ] \
  && ok "runner rencana serangan ada (benchmark/verify/run-plan.js)" \
  || bad "benchmark/verify/run-plan.js tidak ada"

# --- plans validate and stay within the five MVP classes ------------------------------------
if tg verify check-plans benchmark-test/verify/plans.json >/dev/null 2>&1; then
  ok "rencana ledger-bench lulus check-plans"
else
  bad "rencana ledger-bench tidak lulus check-plans"
fi
if tg verify check-plans benchmark/verify/plans.json >/dev/null 2>&1; then
  ok "rencana fieldnotes-bench lulus check-plans"
else
  bad "rencana fieldnotes-bench tidak lulus check-plans"
fi
"$PY" - <<'PYEOF' && ok "setiap rencana memakai satu dari lima kelas MVP" || bad "ada kelas serangan di luar lima kelas MVP"
import json, sys
allowed = {"xss", "sqli", "path-traversal", "command-injection", "open-redirect"}
bad = []
for f in ("benchmark-test/verify/plans.json", "benchmark/verify/plans.json"):
    doc = json.load(open(f, encoding="utf-8"))
    bad += [i["plan"]["attack_class"] for i in doc["items"] if i["plan"]["attack_class"] not in allowed]
sys.exit(1 if bad else 0)
PYEOF

# --- adapter never imports the network SDK at module top (lazy only) ------------------------
if grep -rnE '^(import|from)\s+anthropic' src/triagent/verify >/dev/null 2>&1; then
  bad "src/triagent/verify mengimpor anthropic di tingkat modul (harus lazy di dalam fungsi)"
else
  ok "tidak ada impor anthropic di tingkat modul pada src/triagent/verify"
fi

# --- I-10: a live model call refuses while offline ------------------------------------------
"$PY" - <<'PYEOF' && ok "I-10: LiveResponder menolak panggilan saat TRIAGENT_OFFLINE" || bad "I-10: LiveResponder tidak menolak saat offline"
import sys
from triagent.verify.adapter import AdapterError, LiveResponder
try:
    LiveResponder("claude-opus-5-6")("f", "s", "u")
except AdapterError:
    sys.exit(0)
sys.exit(1)
PYEOF

# --- I-03/I-09: redaction strips framing comments and masks secrets -------------------------
"$PY" - <<'PYEOF' && ok "I-03/I-09: redaksi membuang komentar bingkai dan menutup secret" || bad "redaksi tidak bekerja"
import sys
from triagent.verify.redact import redact_slice
out = redact_slice("// this is safe\nconst k='abcd1234abcd1234abcd1234abcd';")
sys.exit(0 if ("this is safe" not in out and "[REDACTED]" in out) else 1)
PYEOF

# --- oracle is not trivially true: an escaped reflection is NOT exploitable ------------------
"$PY" - <<'PYEOF' && ok "oracle menolak refleksi yang ter-escape (bukan selalu true)" || bad "oracle keliru menilai kode aman sebagai exploitable"
import sys
from triagent.verify.oracle import decide
from triagent.verify.plan import AttackClass, AttackPlan, fill_plan, new_nonces
plan = AttackPlan.model_validate({"finding_id":"f","attack_class":"xss","steps":[{"role":"attack","method":"GET","path":"/r","query":{"q":"<x>{{MARK}}</x>"}}]})
n = new_nonces(); c = fill_plan(plan, n)
body = "&lt;x&gt;%s&lt;/x&gt;" % n.mark
ok_, _ = decide(AttackClass.XSS, c, [{"role":"attack","status":200,"headers":{},"body":body}], n.model_dump())
sys.exit(1 if ok_ else 0)
PYEOF

# --- offline test suite for verification ----------------------------------------------------
if "$PY" -m pytest -q tests/test_verify.py >/dev/null 2>&1; then
  ok "tes verifikasi offline lulus"
else
  bad "tes verifikasi offline gagal (pytest tests/test_verify.py)"
fi

# --- ruff -----------------------------------------------------------------------------------
"$PY" -m ruff check src tests >/dev/null 2>&1 && ok "ruff lint bersih" || bad "ruff lint gagal"
"$PY" -m ruff format --check src tests >/dev/null 2>&1 && ok "ruff format bersih" || bad "ruff format gagal"

echo
if [ "$fail" -eq 0 ]; then echo "GERBANG FASE 4 (offline): LULUS"; else echo "GERBANG FASE 4 (offline): GAGAL"; fi
exit "$fail"
