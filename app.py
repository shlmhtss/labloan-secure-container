"""LabLoan - Sistem Peminjaman Alat Laboratorium (Flask + SQLite).

Semua secret dibaca dari environment variable. Tidak ada credential di source code.
"""
import os
import secrets
import sqlite3
import time
from datetime import date, datetime, timedelta
from functools import wraps

from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("DB_PATH", os.path.join(BASE_DIR, "data", "labloan.db"))
MAX_FAILED = 5
LOCK_SECONDS = 300


def require_env(name):
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Environment variable {name} wajib diisi (lihat .env.example)")
    return value


app = Flask(__name__)
app.config.update(
    SECRET_KEY=require_env("SECRET_KEY"),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=64 * 1024,
)
DUMMY_HASH = generate_password_hash(secrets.token_hex(16))


# ---------------------------------------------------------------- database
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys=ON")
    return g.db


@app.teardown_appcontext
def close_db(_exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    db = sqlite3.connect(DB_PATH)
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin','user')),
        failed_count INTEGER NOT NULL DEFAULT 0,
        locked_until INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS items(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        total INTEGER NOT NULL CHECK(total >= 0),
        available INTEGER NOT NULL CHECK(available >= 0),
        location TEXT NOT NULL DEFAULT ''
    );
    CREATE TABLE IF NOT EXISTS loans(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        item_id INTEGER NOT NULL REFERENCES items(id),
        borrower TEXT NOT NULL,
        qty INTEGER NOT NULL CHECK(qty > 0),
        borrowed_at TEXT NOT NULL,
        due_date TEXT NOT NULL,
        returned_at TEXT,
        created_by TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS audit_log(
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ts TEXT NOT NULL,
        username TEXT,
        ip TEXT,
        action TEXT NOT NULL,
        detail TEXT
    );
    """)
    if db.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        accounts = [
            (os.environ.get("ADMIN_USERNAME", "admin"), require_env("ADMIN_PASSWORD"), "admin"),
            (os.environ.get("USER_USERNAME", "mahasiswa"), require_env("USER_PASSWORD"), "user"),
        ]
        for username, password, role in accounts:
            db.execute("INSERT OR IGNORE INTO users(username,password_hash,role) VALUES(?,?,?)",
                       (username, generate_password_hash(password), role))
    if db.execute("SELECT COUNT(*) FROM items").fetchone()[0] == 0:
        samples = [
            ("IOT-001", "ESP32 DevKit V1", "Mikrokontroler", 10, 10, "Lemari A1"),
            ("IOT-002", "Sensor DHT22", "Sensor", 15, 15, "Lemari A2"),
            ("IOT-003", "Raspberry Pi 4 (4GB)", "Single Board Computer", 5, 5, "Lemari B1"),
            ("NET-001", "Router Mikrotik hAP", "Jaringan", 4, 4, "Rak C1"),
            ("TST-001", "Multimeter Digital", "Alat Ukur", 6, 6, "Rak D1"),
        ]
        db.executemany("INSERT INTO items(code,name,category,total,available,location) VALUES(?,?,?,?,?,?)", samples)
    db.commit()
    db.close()
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass


def audit(action, detail="", username=None):
    db = get_db()
    db.execute("INSERT INTO audit_log(ts,username,ip,action,detail) VALUES(?,?,?,?,?)",
               (datetime.now().isoformat(timespec="seconds"),
                username or session.get("username"),
                request.remote_addr, action, detail[:300]))
    db.commit()


# ---------------------------------------------------------------- security
def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


@app.before_request
def csrf_protect():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        sent = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
        expected = session.get("csrf", "")
        if not expected or not secrets.compare_digest(sent, expected):
            audit("CSRF_REJECTED", request.path)
            abort(400, "CSRF token tidak valid")


@app.after_request
def security_headers(resp):
    resp.headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "no-referrer"
    if session.get("uid"):
        resp.headers["Cache-Control"] = "no-store"
    return resp


def login_required(view):
    @wraps(view)
    def wrapped(*a, **kw):
        if not session.get("uid"):
            return redirect(url_for("login"))
        return view(*a, **kw)
    return wrapped


def role_required(*roles):
    """Authorization (RBAC): dicek di server, bukan hanya menyembunyikan menu."""
    def deco(view):
        @wraps(view)
        @login_required
        def wrapped(*a, **kw):
            if session.get("role") not in roles:
                audit("ACCESS_DENIED", f"{request.method} {request.path}")
                abort(403)
            return view(*a, **kw)
        return wrapped
    return deco


@app.errorhandler(403)
def forbidden(_e):
    return render_template("error.html", code=403, title="ACCESS DENIED",
                           msg="Role kamu tidak punya izin untuk aksi ini."), 403


@app.errorhandler(404)
def not_found(_e):
    return render_template("error.html", code=404, title="Tidak ditemukan", msg="Halaman tidak ada."), 404


@app.errorhandler(400)
def bad_request(e):
    return render_template("error.html", code=400, title="Request ditolak",
                           msg=getattr(e, "description", "Bad request")), 400


# ---------------------------------------------------------------- auth
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:50]
        password = request.form.get("password", "")[:128]
        db = get_db()
        row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        now = int(time.time())
        if row and row["locked_until"] > now:
            audit("LOGIN_LOCKED", "akun terkunci sementara", username)
            flash("Terlalu banyak percobaan gagal. Coba lagi beberapa menit lagi.", "error")
            return render_template("login.html"), 429
        valid = check_password_hash(row["password_hash"] if row else DUMMY_HASH, password) and row is not None
        if valid:
            db.execute("UPDATE users SET failed_count=0, locked_until=0 WHERE id=?", (row["id"],))
            db.commit()
            session.clear()
            session.permanent = True
            session.update(uid=row["id"], username=row["username"], role=row["role"])
            audit("LOGIN_OK", "", row["username"])
            return redirect(url_for("dashboard"))
        if row:
            failed = row["failed_count"] + 1
            locked = now + LOCK_SECONDS if failed >= MAX_FAILED else 0
            db.execute("UPDATE users SET failed_count=?, locked_until=? WHERE id=?",
                       (0 if locked else failed, locked, row["id"]))
            db.commit()
        audit("LOGIN_FAILED", "kredensial salah", username)
        flash("Username atau password salah.", "error")
        return render_template("login.html"), 401
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    audit("LOGOUT")
    session.clear()
    return redirect(url_for("login"))


@app.route("/healthz")
def healthz():
    return "ok"


# ---------------------------------------------------------------- dashboard
@app.route("/")
@login_required
def dashboard():
    db = get_db()
    stats = {
        "jenis": db.execute("SELECT COUNT(*) FROM items").fetchone()[0],
        "total": db.execute("SELECT COALESCE(SUM(total),0) FROM items").fetchone()[0],
        "tersedia": db.execute("SELECT COALESCE(SUM(available),0) FROM items").fetchone()[0],
        "aktif": db.execute("SELECT COUNT(*) FROM loans WHERE returned_at IS NULL").fetchone()[0],
        "telat": db.execute("SELECT COUNT(*) FROM loans WHERE returned_at IS NULL AND due_date < ?",
                            (date.today().isoformat(),)).fetchone()[0],
    }
    recent = db.execute("""SELECT l.*, i.name AS item_name FROM loans l JOIN items i ON i.id=l.item_id
                           ORDER BY l.id DESC LIMIT 5""").fetchall()
    return render_template("dashboard.html", stats=stats, recent=recent)


# ---------------------------------------------------------------- items
def parse_item_form():
    f = request.form
    code, name = f.get("code", "").strip().upper()[:20], f.get("name", "").strip()[:100]
    category, location = f.get("category", "").strip()[:50], f.get("location", "").strip()[:50]
    try:
        total = int(f.get("total", ""))
    except ValueError:
        total = -1
    if not code or not name or not category or not 0 <= total <= 10000:
        return None
    return code, name, category, total, location


@app.route("/items")
@login_required
def items():
    q = request.args.get("q", "").strip()[:50]
    rows = get_db().execute(
        "SELECT * FROM items WHERE name LIKE ? OR code LIKE ? OR category LIKE ? ORDER BY code",
        (f"%{q}%",) * 3).fetchall()
    return render_template("items.html", rows=rows, q=q)


@app.route("/items/new", methods=["GET", "POST"])
@role_required("admin")
def item_new():
    if request.method == "POST":
        data = parse_item_form()
        if not data:
            flash("Data tidak valid (kode, nama, kategori wajib; stok 0-10000).", "error")
            return render_template("item_form.html", item=request.form, mode="new"), 400
        code, name, category, total, location = data
        try:
            get_db().execute(
                "INSERT INTO items(code,name,category,total,available,location) VALUES(?,?,?,?,?,?)",
                (code, name, category, total, total, location))
            get_db().commit()
        except sqlite3.IntegrityError:
            flash("Kode alat sudah dipakai.", "error")
            return render_template("item_form.html", item=request.form, mode="new"), 400
        audit("ITEM_CREATE", f"{code} {name}")
        flash("Alat berhasil ditambahkan.", "ok")
        return redirect(url_for("items"))
    return render_template("item_form.html", item={}, mode="new")


@app.route("/items/<int:item_id>/edit", methods=["GET", "POST"])
@role_required("admin")
def item_edit(item_id):
    db = get_db()
    item = db.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
    if not item:
        abort(404)
    if request.method == "POST":
        data = parse_item_form()
        if not data:
            flash("Data tidak valid.", "error")
            return render_template("item_form.html", item=request.form, mode="edit", item_id=item_id), 400
        code, name, category, total, location = data
        borrowed = item["total"] - item["available"]
        if total < borrowed:
            flash(f"Stok total tidak boleh kurang dari jumlah yang sedang dipinjam ({borrowed}).", "error")
            return render_template("item_form.html", item=request.form, mode="edit", item_id=item_id), 400
        try:
            db.execute("UPDATE items SET code=?,name=?,category=?,total=?,available=?,location=? WHERE id=?",
                       (code, name, category, total, total - borrowed, location, item_id))
            db.commit()
        except sqlite3.IntegrityError:
            flash("Kode alat sudah dipakai.", "error")
            return render_template("item_form.html", item=request.form, mode="edit", item_id=item_id), 400
        audit("ITEM_UPDATE", f"{code} {name}")
        flash("Alat berhasil diperbarui.", "ok")
        return redirect(url_for("items"))
    return render_template("item_form.html", item=item, mode="edit", item_id=item_id)


@app.route("/items/<int:item_id>/delete", methods=["POST"])
@role_required("admin")
def item_delete(item_id):
    db = get_db()
    item = db.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
    if not item:
        abort(404)
    if db.execute("SELECT 1 FROM loans WHERE item_id=? LIMIT 1", (item_id,)).fetchone():
        flash("Alat punya riwayat peminjaman, tidak bisa dihapus.", "error")
        return redirect(url_for("items"))
    db.execute("DELETE FROM items WHERE id=?", (item_id,))
    db.commit()
    audit("ITEM_DELETE", f"{item['code']} {item['name']}")
    flash("Alat dihapus.", "ok")
    return redirect(url_for("items"))


@app.route("/api/items")
@login_required
def api_items():
    rows = get_db().execute("SELECT code,name,category,total,available,location FROM items ORDER BY code").fetchall()
    return jsonify([dict(r) for r in rows])


# ---------------------------------------------------------------- loans
@app.route("/loans")
@login_required
def loans():
    rows = get_db().execute("""SELECT l.*, i.name AS item_name, i.code AS item_code
                               FROM loans l JOIN items i ON i.id=l.item_id ORDER BY l.id DESC""").fetchall()
    return render_template("loans.html", rows=rows, today=date.today().isoformat())


@app.route("/loans/new", methods=["GET", "POST"])
@role_required("admin")
def loan_new():
    db = get_db()
    available = db.execute("SELECT * FROM items WHERE available > 0 ORDER BY name").fetchall()
    if request.method == "POST":
        borrower = request.form.get("borrower", "").strip()[:100]
        due = request.form.get("due_date", "")
        try:
            item_id, qty = int(request.form.get("item_id", "")), int(request.form.get("qty", ""))
            due_d = date.fromisoformat(due)
        except ValueError:
            item_id = qty = 0
            due_d = None
        item = db.execute("SELECT * FROM items WHERE id=?", (item_id,)).fetchone()
        if not borrower or not item or qty < 1 or qty > item["available"] or not due_d or due_d < date.today():
            flash("Data tidak valid / stok tidak cukup / tanggal sudah lewat.", "error")
            return render_template("loan_form.html", items=available, today=date.today().isoformat()), 400
        db.execute("UPDATE items SET available=available-? WHERE id=?", (qty, item_id))
        db.execute("INSERT INTO loans(item_id,borrower,qty,borrowed_at,due_date,created_by) VALUES(?,?,?,?,?,?)",
                   (item_id, borrower, qty, date.today().isoformat(), due_d.isoformat(), session["username"]))
        db.commit()
        audit("LOAN_CREATE", f"{borrower} -> {item['code']} x{qty}")
        flash("Peminjaman dicatat.", "ok")
        return redirect(url_for("loans"))
    return render_template("loan_form.html", items=available, today=date.today().isoformat())


@app.route("/loans/<int:loan_id>/return", methods=["POST"])
@role_required("admin")
def loan_return(loan_id):
    db = get_db()
    loan = db.execute("SELECT * FROM loans WHERE id=?", (loan_id,)).fetchone()
    if not loan:
        abort(404)
    if loan["returned_at"]:
        flash("Sudah dikembalikan sebelumnya.", "error")
        return redirect(url_for("loans"))
    db.execute("UPDATE loans SET returned_at=? WHERE id=?", (date.today().isoformat(), loan_id))
    db.execute("UPDATE items SET available=available+? WHERE id=?", (loan["qty"], loan["item_id"]))
    db.commit()
    audit("LOAN_RETURN", f"loan #{loan_id}")
    flash("Alat dikembalikan.", "ok")
    return redirect(url_for("loans"))


# ---------------------------------------------------------------- admin
@app.route("/admin")
@role_required("admin")
def admin():
    users = get_db().execute("SELECT username, role, failed_count, locked_until FROM users ORDER BY id").fetchall()
    return render_template("admin.html", users=users, now=int(time.time()))


@app.route("/admin/logs")
@role_required("admin")
def admin_logs():
    rows = get_db().execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("logs.html", rows=rows)


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
