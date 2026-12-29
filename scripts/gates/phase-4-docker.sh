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

echo
if [ "$fail" -eq 0 ]; then echo "GERBANG FASE 4 (docker): LULUS"; else echo "GERBANG FASE 4 (docker): GAGAL"; fi
exit "$fail"
