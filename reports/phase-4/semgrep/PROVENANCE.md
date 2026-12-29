# Asal-usul berkas SARIF Semgrep (fase 4, MVP)

Kedua berkas `*.wide.sarif` adalah keluaran NYATA Semgrep OSS 1.181.1 pada aplikasi benchmark,
bukan ditulis tangan. Dihasilkan pada 2026-12-29.

- Image Docker (dipin digest): `semgrep/semgrep@sha256:3db5c7af55eb1f512eac0abf0ab69a97b52c74b5e9a27314c221aee1a78d7ab2` (versi diverifikasi `tool.driver.semanticVersion` = 1.181.1).
- Paket aturan (semua dari registry Semgrep, diambil saat dijalankan): `p/javascript`, `p/nodejs`, `p/expressjs`, `p/security-audit`, `p/owasp-top-ten`, `p/command-injection`, `p/sql-injection`, `p/xss`. Isi paket bisa berubah dari waktu ke waktu, jadi menjalankan ulang bisa memberi hasil lain.
- Perintah (untuk tiap aplikasi): `docker run --rm --mount type=bind,source=<APP>,target=/src,readonly -w /src <image> semgrep scan <--config p/...> --metrics=off --sarif /src`
- `fieldnotes-bench.wide.sarif`: `benchmark/app` (korpus pengembangan). 8 result.
- `ledger-bench.wide.sarif`: `benchmark-test/app` (korpus uji). 7 result.

Berkas disimpan apa adanya, tanpa suntingan. Hitungan per kelas ada di `../alert-counts.md`.
