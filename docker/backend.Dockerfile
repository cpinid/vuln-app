FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && \
    apt-get --no-install-recommends install -y curl && \
    rm -rf /var/lib/apt/lists/*

COPY vuln-api/requirements.txt .
RUN pip install --no-cache-dir --only-binary :all: --require-hashes -r requirements.txt

COPY vuln-api .

ENV UVICORN_HOST=0.0.0.0
ENV UVICORN_PORT=8000

USER 1001:1001
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]