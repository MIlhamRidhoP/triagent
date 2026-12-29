# Analisis susulan uji berbayar pertama

Berkas ini menjelaskan isi folder `reports/phase-4/live/` (hasil uji berbayar pertama, disimpan apa
adanya) dan folder `reports/phase-4/live-rescore/` (skor ulang dari rekaman). Skor ulang adalah
analisis susulan, bukan hasil pengukuran baru: ia memakai rekaman jawaban model dari uji pertama,
tanpa panggilan berbayar baru.

## Metadata uji pertama

- Commit kode saat uji: `8ca6428`.
- Model: `claude-opus-5-6`.
- Biaya: dev 0.08662 USD + test 0.085796 USD (total sekitar 0.17 USD), jauh di bawah batas 5 USD.
- Kunci API dihapus dari environment di akhir skrip. Tidak ada kunci atau data pribadi di berkas hasil.

## Temuan uji pertama

1. Filter keamanan model menolak menyusun rencana serangan untuk kelas ofensif. Dari 7 panggilan
   rencana per split, 5 ditolak (`stop_reason=refusal`, kategori `stop_details=cyber`): semua sqli,
   path-traversal, dan command-injection. Hanya XSS yang dijawab (2 per split). Jalur opini
   (baseline) tidak ditolak sama sekali.
2. Salah tuduh BM-107. BM-107 adalah jebakan (label `fp-trap`): rute `/labels` memakai
   `html.escape`, jadi aman. Pada uji pertama model menyerang rute tetangga `/reports` (yang memang
   rentan, itu BM-101) dan sandbox melihat refleksi mentah, lalu hasilnya tercatat sebagai
   eksploitasi untuk BM-107. Itu membuat satu false positive di split test (fp=1).

Angka uji pertama (sebelum binding): dev tp=1 fp=0 tn=3 fn=4 errors=6; test tp=1 fp=1 tn=2 fn=3
errors=5.

## Skor ulang dengan pengikatan ke rute (binding)

Kode sekarang mengikat bukti ke alert (lihat D-53): langkah serangan harus mengenai rute yang
memuat baris alert. Skor ulang rekaman uji pertama dengan aturan ini ada di
`reports/phase-4/live-rescore/`:

- BM-107 kini `not_attempted` dengan alasan "attack step targets '/reports' but the alert is in
  route '/labels'". False positive hilang (test fp=1 menjadi fp=0). BM-107 tidak menjadi `tn`
  karena rekaman tidak memuat serangan pada rute yang benar; pada mode pemetaan (model memetakan,
  kode menguji), serangan akan dirakit pada `/labels` dan oracle melihat payload ter-escape, sehingga
  BM-107 menjadi `tn`.
- Angka skor ulang: dev tp=1 fp=0 tn=3 fn=4 errors=6; test tp=1 fp=0 tn=3 fn=3 errors=6.

## Batas dan langkah berikut

- ledger-bench (benchmark-test) sekarang sudah pernah dilihat model, jadi tidak boleh lagi disebut
  data test yang belum pernah dilihat. Evaluasi berikutnya butuh aplikasi test baru.
- Penolakan kategori cyber masih perlu dikonfirmasi ulang pada rancangan baru (model hanya memetakan
  rute dan parameter, kode yang menyusun payload). Itu butuh satu uji berbayar pemetaan baru;
  perintah dan perkiraan biaya dilaporkan terpisah, uji itu belum dijalankan.
