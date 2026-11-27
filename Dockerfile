FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY wid_ticket ./wid_ticket

# Rechte explizit setzen: Quell-Dateisysteme wie FAT/exFAT liefern sonst 0700,
# und der unprivilegierte Benutzer könnte den Code nicht lesen.
RUN chmod -R u=rwX,go=rX /app \
    && useradd --system --uid 10001 --no-create-home app
USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=3)"]

# Timeout > WID_HTTP_TIMEOUT, damit Gunicorn langsame BSI-Abrufe nicht abbricht.
CMD ["gunicorn", "--bind", "0.0.0.0:8000", "--workers", "2", "--threads", "4", \
     "--timeout", "60", "--access-logfile", "-", "--no-control-socket", \
     "--worker-tmp-dir", "/tmp", "wid_ticket.wsgi:app"]
