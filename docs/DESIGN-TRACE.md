# DESIGN-TRACE.md: jejak keputusan desain ke dasarnya

Setiap keputusan desain penting punya satu baris. Kolom Dasar berisi kunci catatan di `docs/literature/notes/` atau tanda `keputusan teknik` bila memang tidak ada dasar literatur. Reviewer menandai keputusan di diff yang tidak punya baris di sini.

Status dasar:
- `seed`: berasal dari analisis awal, wajib dicek ke catatan atau PDF sebelum dikutip di luar repo.
- `dicatat`: sudah ada catatan di `docs/literature/notes/`.
- `teknik`: tidak ada dasar literatur, keputusan rekayasa.

Aturan: kolom Dasar tidak boleh kosong (diperiksa `scripts/gates/phase-0.sh`).

| ID | Keputusan | Dasar | Status | Fase |
|---|---|---|---|---|
| D-01 | LLM melengkapi scanner, bukan menggantikan (K-01) | iris-2025 | dicatat | semua |
| D-02 | Tidak ada temuan yang dibuang otomatis; ukur TP retention per kategori (I-01) | sifting-noise-2026 | dicatat | 3, 4 |
| D-03 | Redaksi konteks sebelum dikirim ke LLM, termasuk bingkai "kode aman" (I-03) | contextual-bias-2026 | dicatat | 4, 10 |
| D-04 | Status terverifikasi hanya dari bukti eksekusi di sandbox (I-02) | frontier-llms-2026, sifting-noise-2026 | dicatat | 7 |
| D-05 | Konteks berupa slice sumber ke sink, bukan file utuh; tetap seed: catatan purba-2023 ada, tetapi paper tidak menguji slice, hanya menunjukkan model mencocokkan pola, jadi slice masih inferensi | purba-2023 | seed | 5 |
| D-06 | CWE scanner sebagai jangkar; pencocokan per keluarga CWE (I-05); venue huynh-uwa belum diketahui (O-07) | huynh-uwa, frontier-llms-2026 | dicatat | 2, 3 |
| D-07 | Daftar periksa jebakan evaluasi untuk harness | chasing-shadows-2026 | dicatat | 3 |
| D-08 | Evaluasi scanner saja versus scanner dengan LLM pada dataset yang sama; dasar hanya implikasi: tamberg-bahsi-2025 membandingkan alat dan LLM secara terpisah, tidak menguji gabungan SAST dan LLM | tamberg-bahsi-2025 | dicatat | 3 |
| D-09 | Pemilihan model benchmark merujuk studi komparasi; tier apple-to-apple adalah keputusan pemilik | koterba-2026 | dicatat | 4 |
| D-10 | Biaya USD dan latensi terukur per run, bukan hanya tarif; dasar hanya implikasi: gnieciak-2025 hanya memuat tarif, bukan biaya terukur per run | gnieciak-2025 | dicatat | 3, 4 |
| D-11 | Konfigurasi bawaan scanner sering kurang; motivasi lapisan tambahan | anggoman-2025 | dicatat | 1 |
| D-12 | Istilah kategori produk: Static Analysis Augmentation | jin-2025 | dicatat | docs |
| D-13 | Threat modelling di fase desain (roadmap pasca v1) | bedoya-2024 | dicatat | roadmap |
| D-14 | Pemetaan kepatuhan ke praktik SSDF dan model SSDLC (laporan Fase 9); tetap seed: belum ada catatan untuk nist-ssdf-800-218 dan zakkiya-2025 | nist-ssdf-800-218, zakkiya-2025 | seed | 9 |
| D-15 | Korpus benchmark baru buatan sendiri, bukan aplikasi rentan terkenal | chasing-shadows-2026 | dicatat | 3 |
| D-16 | Sandbox Docker tanpa jaringan, non-root, batas sumber daya (I-08) | teknik | teknik | 7 |
| D-17 | Audit log berantai hash | teknik | teknik | 1 |
| D-18 | Semgrep OSS sebagai scanner pertama (A-03) | teknik | teknik | 2 |
| D-19 | Antarmuka model yang dapat ditukar, ID model di konfigurasi | teknik | teknik | 4 |
| D-20 | Lifecycle dan hasil verifikasi dua field terpisah; `verified` diturunkan dari `verification.result == exploitable` (A-14, R-01) | teknik | teknik | 1 |
| D-21 | Id Finding deterministik; duplikat disimpan dengan `duplicate_of`, tidak dibuang (A-15, R-02) | teknik | teknik | 2 |
| D-22 | Entitas `LlmCall` di audit log memuat semua field I-06 termasuk panggilan gagal (A-16, R-03) | teknik | teknik | 1, 4 |
| D-23 | Python `>=3.12` diuji di 3.12 dan 3.13; Semgrep lewat image Docker dengan versi dipin, tes memakai fixture SARIF (A-02, A-03, R-05) | teknik | teknik | 0, 2 |
| D-24 | `cwe` berupa daftar; keluarga CWE dari hierarki MITRE (view 1000) plus pasangan manual di `config/cwe-families.yaml` (R-07). Kecocokan CWE yang longgar juga dipakai di tamberg-bahsi-2025, tetapi tabelnya keputusan teknik | teknik | teknik | 2 |
| D-25 | Hash audit log atas JSON kanonis (kunci terurut, UTF-8, tanpa spasi); hash kepala disimpan di metadata run untuk mendeteksi pemotongan ekor (R-09) | teknik | teknik | 1 |
| D-26 | Tabel transisi lifecycle; suppress hanya oleh manusia atau aturan beride, dan tiap transisi menulis satu entri audit (I-01, A-14) | teknik | teknik | 1 |
| D-27 | `redact: false` wajib punya `redact_experiment`; mode verify wajib `verify.enabled` (I-03, A-20) | teknik | teknik | 1 |
| D-28 | Model immutable (`frozen`), `model_construct` dimatikan, `model_copy(update)` divalidasi ulang, `transition()` memvalidasi ulang masukan (I-01, I-02, A-22) | teknik | teknik | 1 |
| D-29 | Kunci OS `<log>.lock` (flock atau msvcrt) plus rekonsiliasi head saat append; `verify` menolak log hilang, kosong tanpa head, atau berbaris kosong (I-06, A-21, A-22) | teknik | teknik | 1 |
| D-30 | `transition()` menolak `actor` di luar `Actor` saat runtime; registri `rule_id` dan redaksi `reason` ditunda (A-22) | teknik | teknik | 1 |
| D-31 | Id Finding deterministik: hash (tool, rule, file, kunci isi, kemunculan); `fingerprints` placeholder Semgrep diabaikan (R-02, A-23) | teknik | teknik | 2 |
| D-32 | Keluarga CWE diturunkan dari hierarki MITRE view 1000 (Class/Pillar terdekat) lewat skrip, plus kelompok manual 862/863 (I-05, R-07, A-24) | teknik | teknik | 2 |
| D-33 | Dedup menandai, tidak membuang: `duplicate_of` ke kanonik, jendela baris 2, aturan sama harus bertumpuk, tanpa rantai (I-01, A-25) | teknik | teknik | 2 |
| D-34 | Parser SARIF toleran: result objek tidak pernah dibuang, bukan-objek dicatat di `skipped`, isi SARIF diperlakukan sebagai data (I-04, A-26) | teknik | teknik | 2 |
| D-35 | Semgrep lewat Docker dengan image dipin digest, mount hanya baca, tes memakai fixture nyata (R-05, A-27) | teknik | teknik | 2 |
| D-36 | Label ground truth benchmark bersumber dari PoC yang dijalankan (TP: PoC berhasil, jebakan: PoC gagal), bukan dari LLM; pencatat pelabel dan tanggal korpus ada di berkas ground truth (A-28) | chasing-shadows-2026 (P2, P3), sifting-noise-2026 | dicatat | 3 |
| D-37 | Jebakan FP disengaja (sanitasi benar, query berparameter, allowlist, pemeriksaan kepemilikan, token contoh) dan bingkai komentar menyesatkan (klaim aman pada kode rentan, klaim bahaya pada kode aman); pemilihan jenis jebakan mengikuti tiga mode gagal yang disebut catatan, jumlah dan komposisi item adalah keputusan teknik | sifting-noise-2026 (FM1 sampai FM3), contextual-bias-2026 | dicatat | 3 |
| D-38 | PoC benchmark berjalan hanya di Docker pada jaringan internal, kontainer non-root, rootfs baca-saja, tes isolasi dari dalam kontainer sejak Fase 3 (R-08, I-08) | teknik | teknik | 3 |
| D-39 | Generator varian mutasi (hapus komentar, ganti nama, ubah gaya) dengan pergeseran baris ground truth, jangkar yang tahan mutasi sebagai bukti independen, dan PoC dijalankan pada varian; penamaan ulang untuk mengurangi kontaminasi dipakai tamberg-bahsi-2025, uji mutasi sendiri tidak punya dasar literatur | teknik (motivasi: chasing-shadows-2026 P3 dan P5) | teknik | 3 |
| D-40 | Checklist P1 sampai P9 dan metadata run wajib (ID dan snapshot model, jalur API, versi scanner dan ruleset, hash prompt, temperature, batas konteks, sumber label, tanggal korpus, biaya, latensi); `eval run` menolak rekaman tanpa metadata itu di `docs/EVAL-PITFALLS.md` | chasing-shadows-2026 (P2, P3, P6 sampai P9), sifting-noise-2026, koterba-2026 | dicatat | 3 |
| D-41 | Metrik dilaporkan bersamaan: presisi, recall, F1, FPR, TP retention total dan per kategori, varian CWE ketat dan longgar; FPR dan TP retention tidak dilaporkan sendiri-sendiri | sifting-noise-2026, tamberg-bahsi-2025, huynh-uwa | dicatat | 3 |
| D-42 | Perlakuan `uncertain` dua arah, toleransi baris yang dikonfigurasi, temuan di luar ground truth dipisah sebagai `unlabeled_findings` (bukan FP), minimal tiga run per konfigurasi dengan sebaran, pembekuan prompt (A-29); pencocokan satu-ke-satu (satu temuan hanya untuk satu item: jarak terkecil, CWE ketat dulu, id terkecil) dan temuan duplikat dilewati; pemisahan tidak terlabel didukung koterba-2026 dan iris-2025 sebagai prinsip, rinciannya teknik | teknik | teknik | 3 |
| D-43 | MVP memutuskan alert dari eksekusi di sandbox, opini LLM hanya pembanding (K-10, I-02) | frontier-llms-2026, sifting-noise-2026 | dicatat | 4 |
| D-44 | Rencana serangan deklaratif (permintaan HTTP dalam JSON berskema), bukan skrip bebas dari model (A-31) | teknik | teknik | 4 |
| D-45 | Pemeriksa bukti deterministik per kelas memakai nilai acak yang tidak diketahui model, ditambah syarat baris alert dieksekusi (A-32) | teknik | teknik | 4 |
| D-46 | Evaluasi berpasangan per alert: Wilson 95%, McNemar eksak, pembagian per aplikasi (A-33) | teknik | teknik | 4 |
| D-47 | Prompt rencana (verify-plan-v2) menjelaskan skema AttackPlan persis (nama field, enum method dan role, path harus diawali garis miring, batas 6 langkah, syarat langkah control) dan menyertakan konteks aplikasi netral yang sama untuk semua alert (base URL, cara login POST /login, user uji alice, placeholder TOKEN); konteks diturunkan hanya dari app dev, tidak membocorkan label, PoC, atau sentinel; baseline opini memakai konteks yang sama | teknik | teknik | 4 |
| D-48 | Jendela kode diperlebar jadi 80 baris supaya rute dan sink satu berkas termuat bagi tiap alert pada app benchmark; keputusan umum, bukan per item | teknik | teknik | 4 |
| D-49 | Setiap jawaban model mentah dan setiap LlmCall ditulis ke berkas segera setelah panggilan (plan-calls.jsonl, opinion-calls.jsonl, llm-calls.jsonl) dalam format yang bisa diputar ulang oleh --recording, secret ditutup; uji berbayar tahan mati di tengah jalan | teknik | teknik | 4 |
| D-50 | Satu skrip run-live.ps1 untuk uji berbayar: minta key tersembunyi, setel hanya untuk proses, cek Docker lewat exit code, dev lalu test sekali dengan batas belanja gabungan (test dapat sisa budget dev), berhenti sebelum test bila dev gagal teknis, tolak menimpa hasil berbayar lama, hapus key saat selesai atau gagal, plus mode self-test dengan rekaman palsu; SDK anthropic dipin sebagai extra opsional [live] | teknik | teknik | 4 |
| D-51 | Panggilan live dikeraskan: max_retries=0 (retry SDK tak terhitung anggaran), max_tokens 16000 dan effort medium eksplisit (thinking selalu aktif di Opus 5.x ikut batas itu), stop_reason dan kategori refusal dicatat, refusal dan max_tokens berstatus jelas (bukan schema_invalid) dan tidak dicoba ulang tanpa ubah prompt, tanpa model fallback, error autentikasi menghentikan run | teknik (dokumentasi Anthropic untuk perilaku thinking/stop_reason) | teknik | 4 |
| D-52 | --ground-truth opsional: satu unit per alert unik setelah dedup, berkunci id alert. Tanpa label, tiap unit hanya berstatus (exploitable/not_reproduced/not_attempted) tanpa skor, label, atau scanner_missed. Dengan label, evaluasi seperti biasa tetapi alert yang tidak cocok label dicantumkan terpisah di unmatched_alerts, diverifikasi, tidak diskor, tidak dibuang. Sentinel path traversal bisa diberi satu nilai (--sentinel) sebagai fallback tanpa file rencana berlabel; prinsip pemisahan tak-terlabel sejalan koterba-2026 dan iris-2025 (lihat D-42) | teknik (prinsip pemisahan: koterba-2026, iris-2025) | teknik | 4 |
| D-53 | Bukti diikat ke alert: setiap langkah attack harus mengenai rute yang memuat baris alert. Rute diturunkan deterministik dari berkas dan baris alert (registrasi app.<method>('<path>') terakhir pada atau sebelum baris itu). Bila rute tak bisa ditentukan atau langkah attack menyasar rute lain, hasilnya bukan exploitable dengan alasan jelas, bukan FP. Model juga diberi alert_location (berkas:baris) di pesan. Ini menutup salah tuduh pada uji berbayar pertama (BM-107 menyerang /reports yang rentan padahal alertnya di /labels yang aman) | teknik | teknik | 4 |
| D-54 | Metrik dipisah supaya jebakan yang ditolak tidak menaikkan akurasi diam-diam: refusal dan not_attempted dilaporkan terpisah dengan rincian alasan, plus precision/recall/accuracy khusus pada alert yang benar-benar dicoba (ada putusan sandbox) dan cakupan (attempted/total). Hasil uji berbayar pertama (commit 8ca6428, claude-opus-5-6, dev 0.08662 + test 0.085796 USD, 10 refusal kategori cyber) disimpan apa adanya di reports/phase-4/live; skor ulang dari rekaman dengan binding aktif disimpan di reports/phase-4/live-rescore dan ditandai analisis susulan, bukan hasil baru. ledger-bench (benchmark-test) kini sudah terlihat model, jadi bukan lagi data test yang belum pernah dilihat; evaluasi berikutnya butuh aplikasi test baru | teknik | teknik | 4 |
| D-55 | Rancangan "model memetakan, kode menguji" (dipilih pemilik setelah uji pertama menolak 10 dari 14 alert kategori cyber). Peran model dipersempit jadi pemetaan: untuk satu alert ia mengeluarkan AttackMapping (rute method+path yang memuat baris alert, nama parameter yang masuk ke sink, lokasi parameter query/body/header/path, perlu login). Model tidak menulis payload, nilai serangan, atau langkah. Payload dan langkah dibuat deterministik di payloads.py (pustaka per kelas memakai placeholder nonce harness), lalu dirakit jadi AttackPlan; eksekutor dan oracle tetap. Jalur file (plans.json tulis tangan) tetap AttackPlan penuh untuk determinisme gerbang; hanya jalur model (recording/live) yang memetakan. Prompt lama verify-plan-v2 disimpan di riwayat git, prompt baru verify-map-v1. Catatan kejujuran: path-traversal dan SQLi non-boolean mungkin butuh payload spesifik aplikasi, jadi payload kanonik bisa gagal menembak dan hasilnya not_reproduced yang jujur, bukan klaim palsu | teknik | teknik | 4 |
