# Spectranox AI gateway: python:3-slim plus openssl, running as a non-root user.
FROM python:3-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin gateway

WORKDIR /app
COPY spectranox_gateway.py /app/spectranox_gateway.py

# Inside the container the gateway must listen on all interfaces so the port mapping
# works; publish it on the host as 127.0.0.1:8080 and put the TLS proxy in front.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    SPECTRANOX_GATEWAY_LISTEN=0.0.0.0:8080 \
    SPECTRANOX_GATEWAY_CONFIG=/etc/spectranox-gateway/gateway.json

USER gateway
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD python3 -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3).status == 200 else 1)"

CMD ["python3", "/app/spectranox_gateway.py"]
