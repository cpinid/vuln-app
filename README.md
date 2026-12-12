---

# Guía de Despliegue en Producción

Este documento detalla los pasos necesarios para desplegar la aplicación en un entorno de producción, ya sea en un servidor con dominio público o en una red local utilizando certificados SSL autofirmados.

## Requisitos Previos

Antes de comenzar, asegúrate de tener instalado lo siguiente en tu servidor:

* **Docker**
* **Docker Compose**
* **Puertos 80 y 443** abiertos y disponibles en el firewall de tu servidor.
* Si vas a usar un dominio real, asegúrate de que el registro DNS (A o CNAME) apunte a la IP de tu servidor.

## Configuración Inicial

El proyecto utiliza un archivo `.env` en la raíz para gestionar las variables de entorno de los contenedores. Antes de ejecutar el proyecto, revisa y modifica las credenciales por defecto por motivos de seguridad:

```env
POSTGRES_DB=vulnerabilidades_db
POSTGRES_USER=admin
POSTGRES_PASSWORD=CAMBIAR_ESTA_CONTRASENA
ENCRYPTION_KEY=CAMBIAR_GENERAR_UNA_CLAVE_FERNET
SECRET_KEY=CAMBIAR_ESTE_SECRETO
```

Ninguno de estos valores es reutilizable. Para generar la clave de cifrado:

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

## Hardening del compose actual

El `docker-compose.yml` aplica los controles del Hito 2:

* Nginx escucha en **443 (HTTPS)** y redirige `80 → 443`; la app queda en `https://localhost` (o el host configurado).
* Imágenes fijadas: `timescale/timescaledb:2.28.3-pg15` y `nginxinc/nginx-unprivileged:1.31.7-alpine3.24`.
* Backend y frontend corren **sin privilegios** y con rootfs de solo lectura (`read_only` + `tmpfs`).
* Redes separadas `frontend-net`, `backend-net` y `db-net` (esta última `internal`).
* Límites de CPU/RAM y logs JSON con rotación para los tres servicios.
* Cada servicio recibe solo sus variables; el frontend ya no recibe el `.env` completo.

### Certificados TLS

El contenedor de Nginx corre como UID/GID 101, por lo que necesita poder leer el certificado montado en `./nginx/ssl`:

```bash
mkdir -p nginx/ssl
openssl req -x509 -nodes -newkey rsa:2048 -days 365 \
  -keyout nginx/ssl/nginx-selfsigned.key \
  -out nginx/ssl/nginx-selfsigned.crt \
  -subj "/CN=localhost"
sudo chown -R 101:101 nginx/ssl
```

La cobertura es bloqueante: el backend falla bajo 80 % (`--cov-fail-under=80`) y el frontend bajo los umbrales definidos en `frontend/vite.config.js`.

## Ejecución del Proyecto

El proyecto incluye un script interactivo llamado `iniciar_app.sh` que automatiza la configuración de red, la gestión de certificados SSL y el levantamiento de los contenedores Docker.

Para iniciar el despliegue, otorga permisos de ejecución al script y córrelo con permisos de administrador:

```bash
chmod +x iniciar_app.sh
sudo ./iniciar_app.sh

```

El script te presentará un menú con dos opciones:

### Opción 1: Sin Dominio (Certificados Autofirmados / Local)

Ideal para entornos de desarrollo cerrado o redes locales.

* **Qué hace:** Detiene contenedores previos, copia la configuración de `docker-compose.nodomain.yml` y genera certificados SSL autofirmados usando `openssl`.
* **Cronjobs:** Si existía una tarea de renovación automática de certificados Let's Encrypt de despliegues anteriores, el script la elimina de forma segura.
* **Servicios:** Levanta la base de datos (PostgreSQL 15), la API y el Frontend, exponiendo los puertos 80 y 443.

### Opción 2: Con Dominio (Certificados Let's Encrypt / Prod)

Esta es la opción recomendada para producción real expuesta a internet.

* **Qué necesitas:** El script te pedirá ingresar tu dominio (ej. `midominio.cl`) y un correo electrónico para los avisos de expiración de Let's Encrypt.
* **Qué hace:** 1.  Copia la configuración desde `docker-compose.domain.yml` y `nginx.domain.conf`.
2.  Solicita un certificado SSL oficial utilizando un contenedor temporal de Certbot en modo "standalone".
3.  Levanta la infraestructura (`db-api`, `api`, `frontend` y un contenedor permanente de `certbot`).
* **Renovación Automática:** Si la obtención del certificado es exitosa, el script instala automáticamente un Cronjob en el sistema anfitrión (`# VULN_APP_CERTBOT_RENEWAL`) que ejecutará diariamente a las 03:00 AM el comando de renovación de Certbot y recargará el servidor Nginx para aplicar los cambios.

## Arquitectura de Servicios

En entorno de producción con dominio, Docker Compose levantará los siguientes servicios interconectados a través de la red `app-network`:

1. **db-api:** Base de datos PostgreSQL 15 con un volumen persistente `postgres_api_data`.
2. **api:** Backend construido desde la carpeta `./vuln-api`, con un *healthcheck* configurado que espera a que la base de datos esté lista antes de iniciar.
3. **frontend:** Servidor Nginx que expone los puertos 80 y 443, construido desde `./frontend`. Tiene montados los volúmenes para leer los certificados de Let's Encrypt.
4. **certbot** (Solo Opción 2): Contenedor encargado de gestionar las renovaciones futuras de SSL.

## Inicializar base de datos de prueba (EN desarrollo)
  - Una vez que estes corriendo la apliacion, si quieres puedes insertar algunos datos de prueba en la base de datos (Tipicamente, algun tipo de usuario)
  - Para ello, puedes modificar un archivo seed.sql (para pruebas, por el momento se mantiene) donde debes definir si quieres crear alguna tabla o modificarla y agregar los valores de las tuplas
  - Una vez hecho, para ejectuarlo simplemente utiliza en la carpeta raiz del proyecto instanciado: docker compose exec -T db-api psql -U admin -d vulnerabilidades_db < db-init/seed.sql 
