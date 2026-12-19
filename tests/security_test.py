"""Pengujian keamanan LabLoan. Jalankan setelah container hidup.

  pip install -r tests/requirements.txt
  export ADMIN_PASSWORD=... USER_PASSWORD=...     (sama dengan isi .env)
  python tests/security_test.py [http://localhost:5000]
"""
import os, re, subprocess, sys
import requests

BASE = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5000"
ADMIN = (os.environ.get("ADMIN_USERNAME", "admin"), os.environ["ADMIN_PASSWORD"])
USER = (os.environ.get("USER_USERNAME", "mahasiswa"), os.environ["USER_PASSWORD"])
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  -> {detail}" if detail else ""))


def csrf(s, path="/login"):
    html = s.get(BASE + path).text
    return re.search(r'name="csrf_token" value="([^"]+)"', html).group(1)


def login(creds):
    s = requests.Session()
    r = s.post(BASE + "/login", data={"username": creds[0], "password": creds[1], "csrf_token": csrf(s)},
               allow_redirects=False)
    return s, r


# Test 1 - login benar
s_admin, r = login(ADMIN)
check("Test 1  Login benar -> berhasil (302 ke dashboard)", r.status_code == 302, f"HTTP {r.status_code}")

# Test 2 - password salah
_, r = login((USER[0], "password-salah-123"))
check("Test 2  Password salah -> ditolak (401)", r.status_code == 401, f"HTTP {r.status_code}")

# Test 3 - USER mengakses halaman admin
s_user, _ = login(USER)
r = s_user.get(BASE + "/admin")
check("Test 3  USER -> /admin -> ACCESS DENIED (403)", r.status_code == 403 and "ACCESS DENIED" in r.text, f"HTTP {r.status_code}")
r = s_user.get(BASE + "/admin/logs")
check("Test 3b USER -> /admin/logs -> 403", r.status_code == 403, f"HTTP {r.status_code}")

# Test 3c - USER mencoba aksi tulis (hapus alat) dengan CSRF token valid
tok = csrf(s_user, "/items")
r = s_user.post(BASE + "/items/1/delete", data={"csrf_token": tok})
check("Test 3c USER POST hapus alat -> 403 (RBAC di sisi server)", r.status_code == 403, f"HTTP {r.status_code}")

# Test 3d - tanpa login
r = requests.get(BASE + "/items", allow_redirects=False)
check("Test 3d Tanpa login -> redirect ke /login", r.status_code == 302 and "/login" in r.headers.get("Location", ""), f"HTTP {r.status_code}")

# Test 3e - ADMIN boleh
r = s_admin.get(BASE + "/admin")
check("Test 3e ADMIN -> /admin -> 200", r.status_code == 200, f"HTTP {r.status_code}")

# Test 4 - secret tidak ada di source code
src_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
leaked = []
for name in ("app.py", "Dockerfile", "docker-compose.yml"):
    p = os.path.join(src_dir, name)
    if os.path.exists(p):
        content = open(p, encoding="utf-8").read()
        for secret in (ADMIN[1], USER[1], os.environ.get("SECRET_KEY", "")):
            if secret and secret in content:
                leaked.append(name)
check("Test 4  Secret tidak ditemukan di source code / Dockerfile", not leaked, f"bocor di: {leaked}" if leaked else "bersih")

# Test 5 - container non-root
try:
    out = subprocess.run(["docker", "exec", "labloan", "id"], capture_output=True, text=True)
except FileNotFoundError:
    out = None
if out is not None and out.returncode == 0:
    check("Test 5  Container berjalan sebagai non-root", "uid=0" not in out.stdout, out.stdout.strip())
else:
    print("[SKIP] Test 5  docker exec gagal (nama container bukan 'labloan'?). Cek manual: docker exec labloan id")

# Test 6 - CSRF
r = s_admin.post(BASE + "/items/1/delete", data={})
check("Test 6  POST tanpa CSRF token -> ditolak (400)", r.status_code == 400, f"HTTP {r.status_code}")

# Test 7 - security header
h = requests.get(BASE + "/login").headers
need = ["Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options"]
check("Test 7  Security header terpasang", all(k in h for k in need), ", ".join(k for k in need if k in h))

# Test 8 - brute force lockout (dilakukan terakhir, mengunci akun USER 5 menit)
codes = [login((USER[0], f"salah{i}"))[1].status_code for i in range(6)]
check("Test 8  Brute-force -> akun terkunci sementara (429)", 429 in codes, f"kode: {codes}")

print(f"\nHasil: {sum(results)}/{len(results)} lulus")
sys.exit(0 if all(results) else 1)
