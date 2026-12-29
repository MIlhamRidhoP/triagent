#!/usr/bin/env bash
# Gerbang Fase 4 (MVP, bagian DOCKER): menjalankan verifier di sandbox terisolasi dan memeriksa
# bahwa oracle menilai keenam item TP sebagai exploitable dan keenam jebakan sebagai not_reproduced
# pada aplikasi uji ledger-bench. Butuh Docker. Pembuatan image sekali (npm ci) memakai jaringan
# registry; aplikasi dan runner PoC berjalan di jaringan internal tanpa jalan keluar (I-08).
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
export MSYS_NO_PATHCONV=1

command -v docker >/dev/null 2>&1 || { echo "FAIL: docker tidak ada di PATH"; exit 1; }
docker info >/dev/null 2>&1 || { echo "FAIL: daemon docker tidak terjangkau"; exit 1; }

tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
out="$tmp/out"; command -v cygpath >/dev/null 2>&1 && out="$(cygpath -m "$tmp")/out"

"$PY" -m triagent verify run \
  --app-root benchmark-test \
  --plans benchmark-test/verify/plans.json \
  --ground-truth benchmark-test/ground-truth.yaml \
  --out-dir "$out" > "$tmp/log" 2>&1
rc=$?
sed -n '1,40p' "$tmp/log"
[ "$rc" -eq 0 ] && ok "verify run selesai tanpa error" || bad "verify run keluar dengan kode $rc"

"$PY" - "$out/verify-report.json" <<'PYEOF' && ok "oracle: 6 exploitable, 6 not_reproduced, 0 error" || bad "hasil verifier tidak sesuai harapan"
import json, sys
rep = json.load(open(sys.argv[1], encoding="utf-8"))
run = rep["runs"][-1]
c = run["score"]["counts"]
expect = {"tp": 6, "fp": 0, "tn": 6, "fn": 0, "errors": 0, "total": 12}
sys.exit(0 if c == expect else 1)
PYEOF

# Full pipeline (SARIF to score), hand-written plans, both splits. Proves the end-to-end wiring,
# not model skill: plan_source=file.
pipeline_check() {  # $1 split, $2 corpus, $3 sarif, $4 expected-json
  local sp="$1" root="$2" sarif="$3" expect="$4"
  local od="$out/pipe-$sp"
  "$PY" -m triagent verify pipeline --sarif "$sarif" --app-root "$root" \
    --ground-truth "$root/ground-truth.yaml" --out-dir "$od" --split "$sp" \
    --plan-source file --plans "$root/verify/plans.json" > "$tmp/pipe-$sp.log" 2>&1
  local rc=$?
  sed -n '1,30p' "$tmp/pipe-$sp.log"
  [ "$rc" -eq 0 ] || { bad "pipeline $sp keluar dengan kode $rc"; return; }
  EXPECT="$expect" "$PY" - "$od/pipeline-report.json" <<'PYEOF' \
    && ok "pipeline $sp: skor sesuai harapan" || bad "pipeline $sp: skor tidak sesuai"
import json, os, sys
rep = json.load(open(sys.argv[1], encoding="utf-8"))
sys.exit(0 if rep["score"]["counts"] == json.loads(os.environ["EXPECT"]) else 1)
PYEOF
}

pipeline_check test benchmark-test reports/phase-4/semgrep/ledger-bench.wide.sarif \
  '{"tp":4,"fp":0,"tn":3,"fn":0,"errors":0,"total":7}'
pipeline_check dev benchmark reports/phase-4/semgrep/fieldnotes-bench.wide.sarif \
  '{"tp":4,"fp":0,"tn":3,"fn":1,"errors":1,"total":8}'

echo
if [ "$fail" -eq 0 ]; then echo "GERBANG FASE 4 (docker): LULUS"; else echo "GERBANG FASE 4 (docker): GAGAL"; fi
exit "$fail"
