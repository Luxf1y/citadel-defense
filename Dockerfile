FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY requirements.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt
COPY . .
RUN groupadd --gid 10001 citadel \
    && useradd --uid 10001 --gid citadel --no-create-home --shell /usr/sbin/nologin citadel \
    && mkdir -p /data \
    && chown -R citadel:citadel /app /data

USER 10001:10001
EXPOSE 8080 8787
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=4s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/healthz', timeout=3).read()"]

CMD ["python", "-m", "citadel", "serve", "--config", "config.docker.json"]
