#!/bin/bash

echo "[+] Deteniendo contenedores anteriores..."
docker compose down

echo "[+] Levantando contenedores..."
docker compose up -d --build

echo ""
echo "Contenedores desplegados"
