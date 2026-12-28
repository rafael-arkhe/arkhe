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

ENV PYTHONUNBUFFERED=1 \
    SIMULATION_MODE=true \
    METRICS_PORT=8000

RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]