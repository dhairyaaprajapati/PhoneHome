FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PHONEHOME_DATA_DIR=/data \
    PHONEHOME_HOST=0.0.0.0 \
    PHONEHOME_PORT=8000

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY phonehome_server ./phonehome_server

# Run as an unprivileged user; all state lives in the /data volume.
RUN useradd --system --uid 10001 --no-create-home phonehome \
    && mkdir -p /data && chown phonehome /data
USER phonehome
VOLUME /data
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/status', timeout=4)"

CMD ["python", "-m", "phonehome_server"]
