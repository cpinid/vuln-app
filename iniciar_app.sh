#!/bin/bash
# Detener el script si falla un comando (-e), se usa una variable no definida
# (-u) o falla un paso de una tubería (pipefail). Evita anunciar éxito tras un error.
set -euo pipefail

echo "[+] Deteniendo contenedores anteriores..."
docker compose down

echo "[+] Levantando contenedores..."
docker compose up -d --build

echo ""
echo "Contenedores desplegados"
