FROM python:3.11-slim

ARG SIMULATOR_SCRIPT=roquo_sim.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN groupadd --system --gid 10001 arkhe \
    && useradd --system --uid 10001 --gid arkhe --create-home --shell /usr/sbin/nologin arkhe \
    && mkdir -p /tmp/glass5d \
    && chown -R arkhe:arkhe /app /tmp/glass5d

COPY --chown=arkhe:arkhe http_security.py /app/http_security.py
COPY --chown=arkhe:arkhe ${SIMULATOR_SCRIPT} /app/simulator.py

EXPOSE 8080

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["python", "-c", "import os, sys, urllib.request; port = os.environ.get('PORT', '8080'); resp = urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3); sys.exit(0 if resp.status == 200 else 1)"]

CMD ["python", "/app/simulator.py"]
