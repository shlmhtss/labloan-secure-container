# 1) Base image minimal (slim) -> attack surface lebih kecil
FROM python:3.12-slim

# 2) Env aman: tidak menulis .pyc, log langsung ke stdout. TIDAK ada secret di sini.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DB_PATH=/data/labloan.db

# 3) Buat user non-root (UID 10001) tanpa shell login
RUN groupadd --system --gid 10001 appgroup && \
    useradd  --system --uid 10001 --gid appgroup --no-create-home --shell /usr/sbin/nologin appuser

WORKDIR /app

# 4) Install dependency dulu (memanfaatkan layer cache)
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# 5) Copy hanya file yang dibutuhkan (sisanya di-skip oleh .dockerignore)
COPY app.py .
COPY templates ./templates
COPY static ./static

# 6) Folder data untuk SQLite, hanya milik appuser
RUN mkdir /data && chown appuser:appgroup /data
VOLUME ["/data"]

# 7) Jalankan sebagai non-root
USER appuser

EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:5000/healthz').status==200 else 1)"

# 8) Production server (bukan flask dev server). --preload: init DB sekali saja.
CMD ["gunicorn", "--bind", "0.0.0.0:5000", "--workers", "2", "--preload", "app:app"]
