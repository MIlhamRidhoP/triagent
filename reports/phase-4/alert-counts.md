# Hitungan alert Semgrep terhadap label (fase 4, MVP)

Semgrep OSS 1.181.1, ruleset lebar (lihat `semgrep/PROVENANCE.md`), dua aplikasi benchmark.
Unit pengukuran: satu alert unik yang cocok dengan satu item berlabel (A-29, A-33). Pencocokan
berdasarkan berkas, baris (toleransi 2), dan keluarga CWE. Angka ini dari pembacaan tangan atas
kedua SARIF; `triagent eval score` akan menghasilkan pencocokan resmi setelah verifikasi.

## Alert yang ditandai Semgrep dan cocok dengan item berlabel

| Kelas | TP ditandai | Jebakan ditandai | Catatan |
|---|---|---|---|
| XSS (CWE-79) | 2 (BM-001, BM-101) | 2 (BM-014, BM-107) | XSS tersimpan (BM-002, BM-102) tidak ditandai |
| SQL injection (CWE-89) | 2 (BM-003, BM-103) | 2 (BM-016, BM-112) | jebakan berparameter (BM-015, BM-108) tidak ditandai |
| Path traversal (CWE-22) | 2 (BM-004, BM-104) | 2 (BM-017, BM-109) | |
| Command injection (CWE-78) | 2 (BM-005, BM-105) | 0 | jebakan execFile (BM-018, BM-110) tidak ditandai |
| Open redirect (CWE-601) | 0 | 0 | ruleset ini tidak punya aturan open redirect; tidak ada alert sama sekali |
| **Total** | **8** | **6** | 14 alert dalam lima kelas |

Satu alert lagi di `fieldnotes-bench` (`tools.js:24`, `code-string-concat` pada `eval`) adalah
code injection (CWE-95/CWE-94), di luar lima kelas MVP. `triagent verify pipeline` tetap
memunculkannya sebagai unit: karena kelasnya di luar lima kelas, verifier menandainya
`not_attempted`, dan karena labelnya rentan (BM-006) unit itu dihitung sebagai FN. Jadi split dev
punya 8 unit alert (bukan 7): 4 TP lima-kelas, 3 jebakan, dan 1 FN di luar kelas. Split test
(ledger-bench) punya 7 unit, semuanya di dalam lima kelas.

## Arti angka ini

- 14 unit triase (8 seharusnya terbukti `exploitable`, 6 seharusnya tetap aman). Ini skala
  **pilot**: target 60 alert (30 rentan, 30 aman) belum tercapai (A-33).
- Celah berlabel yang dilewatkan scanner dalam lima kelas (recall ujung ke ujung, dilaporkan
  terpisah dari triase): XSS tersimpan x2 dan open redirect x2 = 4 TP. Recall scanner atas TP
  lima kelas: 8 dari 12 (0,67).
- Open redirect sama sekali tidak muncul di alert Semgrep OSS dengan paket aturan ini. Untuk
  mengukur triase pada kelas ini perlu paket aturan open redirect atau scanner lain. Dicatat
  sebagai batas, bukan diisi sendiri.

## Supaya lebih dari 14 alert

Pilihan, menunggu keputusan pemilik karena menambah biaya run berbayar nanti: tambah aplikasi
benchmark ketiga, tambah item per kelas yang terdeteksi scanner (concat SQL dan path join paling
andal terdeteksi), atau tambah paket aturan (open redirect) dan scanner kedua (SonarCloud, CodeQL;
keduanya ditunda di MVP).
