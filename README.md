# 🔬 LabLoan — Sistem Peminjaman Alat Laboratorium

Aplikasi web sederhana (Flask + SQLite) untuk mencatat alat lab dan peminjamannya,
dikemas dalam Docker container dengan security hardening dasar.
Tugas Personal: **Secure Containerized Application** (Build → Containerize → Test → Secure → Document).

## Fitur
| Fitur | ADMIN | USER |
|---|---|---|
| Dashboard (statistik alat & peminjaman) | ✅ | ✅ |
| Lihat daftar alat, cari, lihat peminjaman | ✅ | ✅ |
| Tambah / edit / hapus alat | ✅ | ❌ |
| Catat peminjaman & pengembalian | ✅ | ❌ |
| Panel admin & Audit log | ✅ | ❌ |

## Struktur
```
labloan/
├── app.py               # aplikasi Flask (auth, RBAC, CRUD, audit log)
├── requirements.txt     # dependency (versi dipin)
├── Dockerfile           # image minimal, non-root, healthcheck
├── .dockerignore
├── docker-compose.yml   # (opsional) hardening runtime tambahan
├── .env.example         # template secret -> salin jadi .env
├── templates/ static/   # tampilan
├── tests/security_test.py
└── docs/SECURITY.md     # assessment, audit matrix, zero trust, jawaban analisis
```

## Cara menjalankan (Docker Desktop)
```bash
# 1. siapkan secret (JANGAN commit .env)
cp .env.example .env            # Windows: copy .env.example .env
# edit .env: isi SECRET_KEY, ADMIN_PASSWORD, USER_PASSWORD
# SECRET_KEY acak: python -c "import secrets; print(secrets.token_hex(32))"

# 2. build image
docker build -t labloan:1.0 .

# 3. jalankan container
docker run -d --name labloan -p 5000:5000 --env-file .env -v labloan-data:/data labloan:1.0

# 4. buka http://localhost:5000
```
Alternatif satu perintah (plus hardening `read_only`, `cap_drop`, `no-new-privileges`):
`docker compose up -d --build`

Alur: **Source Code → Dockerfile → Docker Image → Docker Container → Web Application**

Login pakai username/password yang kamu isi di `.env` (default username: `admin` dan `mahasiswa`).

## Menjalankan tanpa Docker (opsional, untuk development)
```bash
pip install -r requirements.txt
# set env var SECRET_KEY, ADMIN_PASSWORD, USER_PASSWORD dulu, lalu:
python app.py     # http://127.0.0.1:5000
```

## Menjalankan pengujian keamanan
```bash
pip install -r tests/requirements.txt
export ADMIN_PASSWORD=... USER_PASSWORD=... SECRET_KEY=...   # sama dengan .env
python tests/security_test.py http://localhost:5000
```
> Test 8 (brute-force) mengunci akun `mahasiswa` selama 5 menit. Restart container untuk reset tidak diperlukan, cukup tunggu.

## Perintah untuk screenshot wajib
```bash
docker build -t labloan:1.0 .           # (3) proses build
docker images                            # (4)
docker ps                                # (5)
docker exec labloan id                   # (12) bukti non-root: uid=10001(appuser)
docker inspect -f "{{.Config.User}}" labloan                      # (12) User = appuser
docker exec labloan sh -c "grep -rn 'password' /app/app.py"       # (12) tidak ada credential
```
Screenshot lain: source code, Dockerfile, browser (login, login berhasil/gagal, 403 ACCESS DENIED, halaman admin), tabel audit matrix (`docs/SECURITY.md`), hasil `security_test.py`.

## Catatan keamanan
Aplikasi ini untuk keperluan belajar (bukan production): memakai HTTP lokal, SQLite, dan 2 akun yang dibuat saat pertama kali start.
Detail lengkap di [docs/SECURITY.md](docs/SECURITY.md).
