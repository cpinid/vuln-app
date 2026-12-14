# =========================================================
# Etapa 1: construcción. Instala las dependencias en un prefijo
# aislado para copiarlas luego a la imagen final.
# =========================================================
FROM python:3.12.16-slim-bookworm AS builder

WORKDIR /build

COPY vuln-api/requirements.txt .
RUN pip install --no-cache-dir --only-binary :all: --require-hashes \
    --prefix=/install -r requirements.txt

# =========================================================
# Etapa 2: ejecución. Solo runtime, sin herramientas de build
# y con un usuario sin privilegios.
# =========================================================
FROM python:3.12.16-slim-bookworm AS runtime

# curl se usa únicamente para el healthcheck del compose.
RUN apt-get update \
    && apt-get install --no-install-recommends -y curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 app \
    && useradd --system --uid 10001 --gid app --no-create-home app

WORKDIR /app

COPY --from=builder /install /usr/local
COPY --chown=app:app vuln-api .

# PYTHONDONTWRITEBYTECODE evita escribir __pycache__ con el rootfs de solo lectura.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UVICORN_HOST=0.0.0.0 \
    UVICORN_PORT=8000

USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=3).read()" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
