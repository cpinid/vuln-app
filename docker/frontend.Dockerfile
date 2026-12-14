# =========================================================
# Etapa 1: construcción del frontend con Vite.
# =========================================================
FROM node:24.24.0-alpine3.24 AS build

WORKDIR /app

COPY frontend/package*.json .
RUN npm ci --ignore-scripts

COPY frontend .

RUN npm run build

# =========================================================
# Etapa 2: ejecución con Nginx sin privilegios.
# La imagen unprivileged corre como UID/GID 101 y escucha en
# puertos altos (8080/8443), por lo que no necesita root.
# =========================================================
FROM nginxinc/nginx-unprivileged:1.31.7-alpine3.24 AS runtime

USER root
COPY frontend/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
RUN chown -R 101:101 /usr/share/nginx/html /etc/nginx/conf.d/default.conf

USER 101

EXPOSE 8080 8443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1/ || exit 1
