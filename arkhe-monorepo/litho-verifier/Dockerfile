FROM python:3.12-slim

WORKDIR /app

# Instalar dependências do sistema (para WeasyPrint, se necessário)
RUN apt-get update && apt-get install -y --no-install-recommends \
    libpango-1.0-0 libharfbuzz0b libpangoft2-1.0-0 \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY litho_verifier_v310.py .
COPY litho_api.py .
COPY litho_batch.py .
COPY litho_updater.py .

# Criar usuário não-root e diretórios graváveis para dados
RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /data/specs /data/reports \
    && chown -R appuser:appuser /data /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import sys, urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status == 200 else 1)"

CMD ["uvicorn", "litho_api:app", "--host", "0.0.0.0", "--port", "8000"]