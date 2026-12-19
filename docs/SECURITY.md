# Security Assessment & Hardening — LabLoan

## 1. Asset penting
1. Akun & password hash (tabel `users`)
2. Data inventaris & peminjaman (`items`, `loans`)
3. Secret (`SECRET_KEY`, password awal admin/user)
4. Audit log
5. Container & host Docker

## 2. Temuan (security assessment, kondisi SEBELUM hardening)
| No. | Temuan | Risiko |
|---|---|---|
| 1 | Tidak ada authentication | User tidak teridentifikasi, semua orang bisa ubah data |
| 2 | Semua user punya akses sama | Excessive privilege, user biasa bisa hapus data |
| 3 | Password/secret ditulis di source code | Credential leakage lewat GitHub / image |
| 4 | Container berjalan sebagai root | Privilege escalation ke host jika container ditembus |
| 5 | File database bisa diakses/ditimpa bebas | Unauthorized access, data tampering |
| 6 | Form tanpa CSRF token | Aksi tidak sah lewat situs lain |
| 7 | Tidak ada pembatasan login | Brute-force password |
| 8 | Tidak ada logging | Serangan tidak terdeteksi, tidak ada jejak audit |

## 3. Security Hardening yang diterapkan
| Area | Implementasi di LabLoan |
|---|---|
| Authentication | Login username+password; password disimpan sebagai hash (`werkzeug` scrypt/pbkdf2); pesan error generik; session cookie `HttpOnly`, `SameSite=Lax`, timeout 30 menit; lockout 5 gagal → 5 menit; hash dummy agar waktu respons tidak membocorkan username |
| Authorization / RBAC | Role `admin` & `user`; decorator `@role_required("admin")` pada semua route tulis & `/admin`; dicek di server (bukan hanya menyembunyikan menu); gagal → HTTP 403 + log |
| Least privilege | `user` hanya GET (lihat alat/peminjaman). `admin` mengelola data. DB user di container hanya punya akses ke `/data` |
| Secret management | `SECRET_KEY`, `ADMIN_PASSWORD`, `USER_PASSWORD` dari environment variable; app **gagal start** jika tidak diisi; `.env` ada di `.gitignore` & `.dockerignore`; tidak ada `ENV`/`COPY .env` di Dockerfile |
| Container security | (a) base image `python:3.12-slim`; (b) non-root `appuser` UID 10001, shell `nologin`; (c) `.dockerignore`; (d) secret tidak masuk image; (e) dependency dipin versinya; (f) gunicorn, bukan dev server; (g) `HEALTHCHECK`; (h) compose: `read_only`, `cap_drop: ALL`, `no-new-privileges` |
| Aplikasi | Query SQL berparameter (anti SQL injection); Jinja2 autoescape (anti XSS); CSRF token; validasi input; header `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`; `Cache-Control: no-store` untuk halaman login |
| Monitoring | Tabel `audit_log` (LOGIN_OK/FAILED/LOCKED, ACCESS_DENIED, CSRF_REJECTED, ITEM_*, LOAN_*) + halaman `/admin/logs` |

Vulnerability scanning (opsional): `docker scout quickview labloan:1.0` atau `trivy image labloan:1.0`.

## 4. Security Audit Matrix
| No. | Asset | Threat | Vulnerability | Risk | Security Control | Status |
|---|---|---|---|---|---|---|
| 1 | User account | Credential theft / brute-force | Tidak ada login & tanpa pembatasan percobaan | High | Authentication + hash password + lockout | Fixed |
| 2 | Data inventaris & peminjaman | Unauthorized modification | Semua user punya hak sama | High | RBAC (admin/user) di server | Fixed |
| 3 | Source code / image | Secret leakage | Password hard-code | High | Environment variable, `.env` di-ignore | Fixed |
| 4 | Container | Privilege escalation | Berjalan sebagai root | Medium | Non-root user, `cap_drop`, `no-new-privileges` | Fixed |
| 5 | Endpoint tulis (POST) | Unauthorized operation / CSRF | Access control lemah, tanpa CSRF token | High | `@role_required` + CSRF token | Fixed |
| 6 | Session | Session hijacking | Cookie tanpa flag, tanpa timeout | Medium | HttpOnly, SameSite, timeout 30 menit | Fixed |
| 7 | Database | SQL injection | Query string concatenation (jika ceroboh) | High | Parameterized query + validasi input | Fixed |
| 8 | Aplikasi web | XSS / clickjacking | Output tanpa escape, tanpa header | Medium | Autoescape Jinja2, CSP, X-Frame-Options | Fixed |
| 9 | Audit log | Serangan tidak terdeteksi | Tidak ada logging | Medium | Audit log + halaman admin | Fixed |
| 10 | Transport | Sniffing password | HTTP polos | Medium | Belum (lokal). Rencana: reverse proxy HTTPS + `COOKIE_SECURE=1` | Open (accepted) |

## 5. Pengujian keamanan
| Test | Skenario | Hasil yang diharapkan |
|---|---|---|
| 1 | Login username & password benar | Berhasil, redirect ke dashboard |
| 2 | Password salah | Ditolak (401), pesan generik |
| 3 | USER buka `/admin` | **ACCESS DENIED** (403) |
| 3b-c | USER buka `/admin/logs`, POST hapus alat | 403 |
| 3d | Tanpa login buka `/items` | Redirect ke `/login` |
| 4 | Cari credential di source code | Tidak ditemukan (`grep`) |
| 5 | `docker exec labloan id` | `uid=10001(appuser)`, bukan root |
| 6 | POST tanpa CSRF token | 400 |
| 7 | Cek response header | CSP, X-Frame-Options, nosniff ada |
| 8 | 6x login salah | Akun terkunci (429) |

`tests/security_test.py` mengotomatiskan test di atas.

## 6. Zero Trust Mini Analysis
Prinsip: *never trust, always verify*. Pada LabLoan:

```
User → Authentication → Authorization → Least Privilege → Application → Database
```
- **Authentication**: setiap request ke halaman terproteksi wajib membawa session valid; tanpa itu diarahkan ke login. Jaringan lokal/localhost tidak otomatis dipercaya.
- **Authorization**: role dicek **di setiap request** pada sisi server, bukan hanya saat login.
- **Least privilege**: `user` hanya baca; `admin` kelola data; proses di container berjalan sebagai non-root dengan capability dibuang, hanya bisa menulis ke `/data`.
- **Verification**: input divalidasi, CSRF token diverifikasi, session kedaluwarsa 30 menit, akun dikunci saat terindikasi brute-force.
- **Monitoring/logging**: login sukses/gagal, akses ditolak, dan perubahan data dicatat di audit log untuk deteksi dan pelacakan.

## 7. Jawaban Pertanyaan Analisis
1. **Authentication vs authorization**: authentication memastikan *siapa* user-nya (login username+password). Authorization menentukan *apa yang boleh* dilakukan user itu (admin boleh CRUD, user hanya lihat).
2. **Kenapa butuh RBAC**: data inventaris harus dijaga integritasnya. Peminjam cukup melihat ketersediaan alat; hanya petugas lab yang boleh mengubah stok/peminjaman.
3. **Risiko semua user = admin**: siapa pun bisa menghapus/mengubah data, menutupi jejak, dan satu akun yang dibobol berdampak ke seluruh sistem.
4. **Risiko password di source code**: ikut ter-commit ke GitHub dan tertanam di image Docker, sehingga siapa pun yang punya akses repo/image bisa memakainya; sulit di-rotate.
5. **Risiko container root**: bila aplikasi ditembus, penyerang punya hak root di dalam container dan lebih mudah escape ke host atau merusak mount/volume.
6. **Asset terpenting**: data akun (hash password), data inventaris & peminjaman, secret aplikasi, audit log.
7. **Threat**: brute-force/credential stuffing, akses tanpa izin (privilege abuse), kebocoran secret, CSRF, SQL injection, XSS, privilege escalation lewat container.
8. **Vulnerability (awal)**: tanpa authentication, tanpa pembedaan hak akses, secret hard-code, container root, tanpa CSRF protection, tanpa pembatasan login.
9. **Pengurangan risiko**: auth + lockout menutup akses anonim dan brute-force; RBAC membatasi dampak akun biasa; env var mencegah kebocoran secret; non-root + cap_drop memperkecil dampak jika container ditembus; audit log memungkinkan deteksi.
10. **Zero Trust**: lihat bagian 6.
