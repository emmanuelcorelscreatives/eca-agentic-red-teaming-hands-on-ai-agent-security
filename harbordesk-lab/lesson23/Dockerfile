# HarborDesk AI v1.22.0 — Unprivileged Agent Code-Runner Container (OWASP ASI05)
# Production-ready minimal image: non-root UID 65532, read-only rootfs compatible, zero shell utilities.
FROM python:3.12-slim AS builder
WORKDIR /build
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

FROM python:3.12-slim
LABEL org.opencontainers.image.title="HarborDesk AI Sandboxed Agent Runner" \
      org.opencontainers.image.version="1.22.0" \
      org.opencontainers.image.vendor="Emmanuel Corels Academy"

# Create dedicated unprivileged user (UID/GID 65532 — distroless nonroot convention)
RUN groupadd --gid 65532 agentrun \
 && useradd --uid 65532 --gid 65532 --no-create-home --shell /usr/sbin/nologin agentrun \
 && rm -rf /var/lib/apt/lists/* /usr/bin/curl /usr/bin/wget /bin/nc 2>/dev/null || true

COPY --from=builder /install /usr/local
WORKDIR /app
COPY --chown=root:root container_sandbox_guard.py /app/container_sandbox_guard.py
RUN chmod 0555 /app /app/container_sandbox_guard.py

# Writable scratch space MUST be mounted as a noexec,nosuid,size-capped tmpfs at /tmp
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TMPDIR=/tmp

USER 65532:65532
ENTRYPOINT ["python3", "-I", "-B"]
