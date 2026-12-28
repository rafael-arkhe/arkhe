FROM python:3.11-slim

WORKDIR /app

# Dependências do serviço
COPY event-processor/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Código do pipeline
COPY src /app/src
COPY core /app/core
COPY simulators/__init__.py /app/simulators/__init__.py
COPY simulators/http_security.py /app/simulators/http_security.py
COPY verbal_events_processor.py /app/verbal_events_processor.py
COPY event-processor/app /app/app

RUN groupadd --system --gid 10001 arkhe \
    && useradd --system --uid 10001 --gid arkhe --create-home --shell /usr/sbin/nologin arkhe \
    && chown -R arkhe:arkhe /app

ENV PYTHONUNBUFFERED=1 \
    SIMULATION_MODE=true \
    METRICS_PORT=8000

EXPOSE 8000

USER 10001:10001

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]