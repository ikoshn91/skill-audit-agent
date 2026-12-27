# Prototipe Nebius v0 — pemindai keamanan skill agen

Dibuat 27 Des 2026, dua hari sebelum fase prototipe resmi di rencana
(29 Des–15 Jan). Ini fondasi konsep Nebius yang dipilih iko 25 Des:
cek deterministik dulu, skor 0–100, verdict GO / CAUTION / BLOCK;
model Token Factory nanti hanya menjelaskan temuan dengan bukti.

## Cara jalan

```
python3 skill_audit.py <folder-skill> [--json laporan.json] [--md laporan.md]
```

Stdlib saja, tanpa jaringan, tanpa API key. Exit code 1 bila BLOCK.

## Aturan v0 (11)

Kritis: permintaan seed phrase/private key, `curl | sh`, eksfiltrasi
`.env`/environment. Tinggi: endpoint IP mentah, `eval/exec`, `rm -rf`
path luas. Sedang: `chmod 777`, blob base64 panjang, install tanpa pin
versi, TLS verify mati. Rendah: `sudo`. Satu pengurangan per aturan per
file, jadi pola berulang tidak menjatuhkan skor sendirian.

## Hasil uji 27 Des 2026

- `bsc-contract-audit` (6 file): **100/100 GO**, 0 temuan.
- `on_chain_safety_rails` (2 file): **100/100 GO**, 0 temuan.
- `binance-agentic-wallet` (25 file): **100/100 GO**, 0 temuan
  (contoh laporan: `contoh-laporan.md` / `.json`).
- `fixtures/skill-jahat` (fixture sengaja jahat): **5/100 BLOCK** —
  seed phrase, curl|sh, IP mentah, semua dengan bukti baris.

## Berikutnya (sesuai rencana)

1. Pendaftaran: join Devpost + Nebius Builder Program (iko; approval
   bisa 2 hari kerja — ini penentu jadwal kredit $75).
2. 29 Des–15 Jan: tambah cek kontrak BSC + kasus uji GO/CAUTION/BLOCK
   dari audit lama; repo publik MIT setelah iko setuju.
3. 16–17 Jan: Frontier, Nebius berhenti total.
4. 18 Jan–8 Feb: sambungkan Token Factory (penjelasan) + Tavily.
