# ctf-toolkit

Monorepo koleksi tool CTF lintas bahasa (Rust + Python) yang dirancang untuk kecepatan analisis forensik, decoding otomatis, dan keteraturan workflow saat kompetisi.

## Struktur Monorepo

```text
ctf-toolkit/
├── rust-tools/
│   └── flaghunt/          # Fast Flag Hunter & Forensics Scanner (Rust)
├── python-tools/
│   ├── ctf_recon.py       # Artifact Analyzer & Flaghunt Orchestrator
│   ├── autodecode.py      # CLI Mini-CyberChef (multi-layer auto-decoder)
│   ├── requirements.txt   # Dependensi opsional Python
│   └── templates/         # Boilerplate starter (Pwn, Web, Crypto)
└── Makefile               # Satu perintah untuk build Rust, setup venv, & test
```

## Quick Start

```bash
# Build binary release Rust & siapkan virtual environment Python
make all

# Jalankan seluruh unit test Rust dan smoke test Python
make test
```

## 1. Fast Flag Hunter (`flaghunt`)

Tool CLI multithreaded berbasis Rust (`memmap2`, `regex::bytes`, `rayon`, `walkdir`, `clap`) untuk memindai file forensik berukuran besar (memory dump, `.pcap`, `.img`) atau direktori berisi ribuan file tanpa memuat seluruh file ke RAM.

### Contoh Penggunaan

```bash
# Pindai file atau direktori secara rekursif (default pattern: CTF{...})
./rust-tools/flaghunt/target/release/flaghunt /path/ke/memory.raw

# Pola regex kustom + deteksi magic bytes tersembunyi + ekspor JSON
./rust-tools/flaghunt/target/release/flaghunt /path/ke/dump \
  -p "CTF\{[^}\r\n]+\}" \
  --magic \
  -c 16 \
  -o hasil.json
```

### Contoh Output

```text
[MATCH] memory.raw @ 0x004A1F20 -> CTF{m3m0ry_m4pp3d_f4st}
[MATCH] dump/log_42.bin @ 0x0000108C -> CTF{h1dd3n_1n_pl41n_s1ght}
Selesai dalam 0.01 detik (16.01 MB dipindai, 2 file, 2 temuan).
```

## 2. Python Tools

- **`python-tools/autodecode.py`** — auto-decode berlapis untuk URL, Binary, Hex, Base32, Base64, dan ROT13:
  ```bash
  python3 python-tools/autodecode.py "Q1RGe2F1dG9kZWNvZGVfb2t9" --rot13
  ```
- **`python-tools/ctf_recon.py`** — menampilkan tipe file, ukuran, SHA-256, entropi Shannon, lalu menjalankan `flaghunt`:
  ```bash
  python3 python-tools/ctf_recon.py /path/ke/file.bin --magic
  ```
- **`python-tools/templates/`** — boilerplate awal untuk kategori `crypto_template.py`, `web_template.py`, dan `pwn_template.py`.
