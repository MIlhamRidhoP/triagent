# PLAN.md: peta fase triagent

Dokumen hidup. Diperbarui orkestrator di akhir tiap fase. Status: `[ ]` belum, `[~]` berjalan, `[x]` lulus gerbang.

Aturan umum: satu fase hanya selesai bila `scripts/gate.sh N` lulus dan review tidak menyisakan temuan kritis. Developer menulis gerbang fase sebelum menulis kode. Alur lengkap ada di `CLAUDE.md`.

## Ringkasan

| Fase | Judul | Developer | Titik cek | Perkiraan kuota* | Status |
|---|---|---|---|---|---|
| 0 | Fondasi, guard, literatur, validasi SPEC | Sonnet | - | 3 sampai 5% | [x] |
| 1 | Kerangka, skema, CLI, audit log | Sonnet | - | 4 sampai 8% | [x] |
| 2 | Ingest SARIF, adapter Semgrep, dedup | Sonnet | - | 4 sampai 8% | [x] |
| 3 | Benchmark dan harness evaluasi | Sonnet (instruksi pemilik; rencana semula Opus) | **C1** | 8 sampai 14% | [x] |
| 4 | MVP: buktikan alert di sandbox (`triagent verify`) | sesi pemilik | **C2** | belum diketahui | [~] |

Rencana lama fase 4 sampai 10 diganti MVP ini atas keputusan pemilik (2026-12-29, lihat K-10 dan A-30 di `DECISIONS.md`). Isi yang ditunda ada di "Ditunda" di bawah.

*Persen dari batas mingguan paket Max 5x, dan hanya tebakan kasar. Total sekitar 75 sampai 140% dari satu minggu. Kalibrasi dengan tabel pemakaian di bawah setelah Fase 1. Di Max 20x kemungkinan sekitar setengahnya.

## Titik cek

Di titik cek orkestrator berhenti dan mengirim satu laporan (maksimal satu halaman): apa yang jadi, hasil gerbang, temuan review yang tersisa, keputusan yang butuh pemilik, kuota terpakai. Pemilik membalas "lanjut" atau memberi koreksi singkat. Setelah "lanjut", orkestrator merge branch fase ke `main` dan meneruskan.

- **C1** setelah Fase 3: fondasi dan alat ukur siap.
- **C2** setelah Fase 4: MVP siap dinilai. Merge ke `main`, run berbayar, dan lisensi diputuskan pemilik.

## Rincian fase

### Fase 0: fondasi

Tujuan: semua pengaman bekerja sebelum satu baris kode produk ditulis.
- Jalankan `scripts/setup.sh` dan `scripts/install-guard.sh`; lulus `scripts/guard-selftest.sh`.
- Verifikasi pengaturan agent: model tiap agent sesuai tabel di `CLAUDE.md` (pemilik memeriksa `/agents` dan `/permissions` sekali, lihat `docs/LAUNCH.md`).
- Triase PDF di `docs/literature/pdf/`: pemilik menaruh file, explorer memetakan, developer menulis catatan untuk semua paper berprioritas `core` di `docs/literature/INDEX.md` memakai `NOTE-TEMPLATE.md`.
- Architect memvalidasi `SPEC.md` dan menandai keputusan yang perlu diubah di `DECISIONS.md`.
- Lengkapi `docs/DESIGN-TRACE.md` sehingga tiap baris punya dasar atau ditandai keputusan teknik.
Gerbang: `scripts/gates/phase-0.sh`.

### Fase 1: kerangka dan skema
- `pyproject.toml`, paket `src/triagent`, `tests/`, CLI `triagent --help`.
- Model `Finding` dan skema JSON, pemuat konfigurasi `.triagent.yml`, audit log berantai hash.
- CI menjalankan hygiene, ruff, dan pytest.
Gerbang: pytest dan ruff hijau; tes skema, tes audit log (rantai hash terdeteksi rusak bila diubah).

### Fase 2: ingest dan normalisasi
- Parser SARIF 2.1.0 ke `Finding`.
- Adapter Semgrep (menjalankan CLI bila ada, atau memakai fixture SARIF).
- Dedup (lokasi berdekatan, keluarga CWE yang sama). Tabel keluarga CWE termasuk pasangan yang sering tertukar (misalnya 862 dan 863).
Gerbang: tes golden pada fixture SARIF nyata; tes dedup.

### Fase 3: benchmark dan harness (Opus)
- Konsultasi `literature-advisor` untuk desain metrik dan protokol.
- Aplikasi benchmark baru di `benchmark/`, kerentanan ditanam, ground truth `ground-truth.yaml` (CWE, file, baris, kategori, skrip PoC), termasuk jebakan false positive.
- Generator varian mutasi.
- `triagent eval`: precision, recall, F1, FPR, TP retention per kategori, tabel per item, biaya, latensi, metadata run. Mode rekaman untuk tes.
- `docs/EVAL-PITFALLS.md`.
Gerbang: tes metrik pada kasus yang dihitung tangan; ground truth tervalidasi skema; PoC benchmark berjalan.
Titik cek: **C1**.

### Fase 4: MVP, buktikan alert di sandbox

Masalah: alert scanner tidak menjawab apakah celahnya bisa dieksploitasi. Keputusan MVP datang dari hasil eksekusi, bukan opini model (I-02).

Alur: alert Semgrep, potongan kode yang diredaksi, model menulis rencana serangan (JSON berskema, hanya permintaan HTTP), eksekutor menjalankannya di sandbox, pemeriksa bukti per kelas memutuskan.

Lingkup: lima kelas (XSS, SQL injection, path traversal, command injection, open redirect), satu model, konteks jendela kode, maksimal 3 percobaan per alert, aplikasi Express.

Langkah:
- [x] 4.1 Perbaikan temuan audit: batas folder di `normalize_path`, kebocoran label BM-002.
- [x] 4.2 Semgrep nyata pada benchmark, SARIF dan asal-usulnya disimpan, jumlah alert per item dan kelas.
- [x] 4.3 Aplikasi uji kedua dengan label dari PoC (draf, belum diperiksa orang kedua).
- [x] 4.4 Skema rencana serangan, sandbox, pemeriksa bukti, status hasil.
- [x] 4.5 Adapter satu model: redaksi, batas biaya total per run (dicek sebelum tiap panggilan), mode rekaman, validasi finding_id/attack_class, tolak model tanpa harga di mode live. Tes memakai jawaban buatan. Belum pernah dipanggil live.
- [x] 4.6 `triagent verify` (check-plans, run) dan `triagent verify pipeline` (SARIF sampai skor, sumber rencana file/recording/live), baseline opini (adapter + mode rekaman + McNemar lewat score). Evaluasi memakai unit alert Semgrep, split dev (fieldnotes-bench) dan test (ledger-bench), alert gagal berlabel rentan dihitung FN. Angka 6/6 di `triagent verify run` hanya menguji sandbox dan oracle memakai rencana tulis tangan, bukan kemampuan model.
- [x] 4.7 README sesuai yang benar-benar jalan, termasuk batas: rencana pilot ditulis tangan, label belum dicek orang kedua, run model belum pernah dijalankan.
- [ ] 4.8 Run berbayar (plan_source live + baseline opini live): menunggu persetujuan pemilik (model, anggaran, API key). Mesin lengkap, offline menolak panggilan.

Pengukuran:
- Unit: satu alert unik setelah dedup yang cocok dengan satu item berlabel. Pencocokan memakai aturan A-29 (berkas sama, toleransi 2 baris, CWE ketat dan longgar, satu-ke-satu).
- `fieldnotes-bench` adalah data pengembangan. Aplikasi kedua adalah data uji. Pembagian per aplikasi, bukan per alert. Varian mutasi hanya uji ketahanan, bukan sampel baru.
- TP: `exploitable` dan label rentan. FP: `exploitable` dan label aman. FN: label rentan tetapi `not_reproduced` atau `not_attempted`. TN: label aman dan bukan `exploitable`.
- Presisi dan recall dilaporkan dengan interval Wilson 95%, total dan per kelas. Celah yang tidak ditandai Semgrep dilaporkan terpisah sebagai recall ujung ke ujung.
- Pembanding: (a) semua alert dianggap benar; (b) opini model yang sama dengan konteks yang sama tanpa eksekusi. Beda (b) diuji dengan McNemar eksak.
- Target 60 alert uji (30 rentan, 30 aman). Di bawah itu hasilnya disebut pilot.
- Tiga run mengukur kestabilan, bukan menambah sampel.
- Alert tanpa label ditinjau manual sebelum hasil model dibuka.

Gerbang: `scripts/gates/phase-4.sh` (offline) dan `scripts/gates/phase-4-docker.sh` (butuh Docker).
Titik cek: **C2**.

### Ditunda

Tidak dikerjakan di MVP dan butuh keputusan baru: triase tiga penyedia, slicing tree-sitter, komentar PR dan GitHub Action, perbaikan otomatis, dashboard, SonarCloud dan CodeQL, TypeScript, kelas otorisasi, SSRF, dan prototype pollution.

## Catatan pemakaian kuota

Diisi orkestrator dari `scripts/usage.sh` di awal dan akhir tiap fase.

| Fase | Tanggal | Meter sebelum (%) | Meter sesudah (%) | Selisih | Catatan |
|---|---|---|---|---|---|
| 0 | 2026-10-26 | belum tersedia | belum tersedia | belum diketahui | Guard baru dipasang di fase ini; status line aktif setelah sesi dimulai ulang, jadi `scripts/usage.sh` belum punya data. Reviewer Sonnet (instruksi pemilik), architect Opus. Siklus perbaikan 1 tanpa architect (temuan kecil). A-07, A-08, A-09, A-11 belum diuji. |
| 1 | 2026-10-26 | belum tersedia | belum tersedia | belum diketahui | Gerbang lulus, 107 tes, review siklus 2 PASS. Minor tersisa: R-07 (`__dict__`/copy.copy lolos model, tertangkap transition) dan R-08 (verify di direktori baca-saja). Python 3.12 dan CI GitHub belum terbukti. |
| 2 | 2026-10-26 | belum tersedia | belum tersedia | belum diketahui | Gerbang lulus, 209 tes, review siklus 1 PASS tanpa kritis/mayor. Fixture SARIF nyata (Semgrep 1.181.1 via Docker). Minor ditunda: validasi `location.file` (wajib di fase 5), `suppressions`/`baselineState` tidak dibaca, kolom tidak dipakai dedup, tanpa batas ukuran SARIF, hash di dev-report salah sebut berkas. |
| 3 | 2026-10-26 | belum tersedia | belum tersedia | belum diketahui | Gerbang lulus (63 PASS), 258 tes, review Opus siklus 2 PASS. Minor tersisa: label bocor di benchmark/app/README.md (BM-002), strip-prefix tanpa batas segmen, BM-009 dipersempit ke satu baris. Developer Sonnet, bukan Opus, mengikuti instruksi 'Opus hanya untuk architect'. |
| | | | | | |

## Status berjalan

Terakhir diperbarui: 2026-12-29, C1 disetujui pemilik, fase 0 sampai 3 sudah di `main` (`b6635df`).
Fase aktif: 4 (MVP) di branch `phase/4-verify`
Langkah terakhir yang lulus: fase 3, CI hijau
Hal yang sedang dikerjakan saat berhenti: 4.8 (run berbayar) menunggu persetujuan pemilik
