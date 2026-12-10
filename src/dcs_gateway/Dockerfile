# Hardened Rootless Python 3.12 Container for DCS-MCP Gateway (UID 10001)
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/src

WORKDIR /app
RUN apt-get update && \
    apt-get upgrade -y --no-install-recommends && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt && \
    pip uninstall -y pip setuptools || true && \
    rm -rf /usr/local/lib/python3.12/ensurepip \
           /usr/local/lib/python3.12/site-packages/pip* \
           /usr/local/lib/python3.12/site-packages/setuptools* \
           /usr/lib/python3*/dist-packages/setuptools*

COPY src/ ./src/
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin appuser && \
    mkdir -p /mnt/dcsdata && \
    chown -R 10001:10001 /app /mnt/dcsdata

USER 10001
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8081/healthz', timeout=3)" || exit 1

CMD ["uvicorn", "dcs_gateway.mcp_server:create_app", "--factory", "--host", "0.0.0.0", "--port", "8081"]
