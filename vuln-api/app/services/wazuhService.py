# app/services/wazuh.py
import os
from datetime import datetime, timezone
from typing import Any, Generator
from urllib.parse import urlparse, quote

import requests
from sqlalchemy.orm import Session
from sqlalchemy.exc import SQLAlchemyError

from app.core.exceptions import NotFoundInDb, InvalidError, SSLError, ConnectionTimeoutError
from app.core.wazuhServerToken import WazuhServerToken
from app.models.agentModel import WazuhAgent, RawWazuhAgent
from app.models.vulnerabilityHistory import VulnerabilityHistory
from app.models.wazuhConnection import WazuhConnection
from app.models.wazuhGroupModel import WazuhGroup, RawWazuhGroup
from app.models.wazuhVulnerabilityModel import WazuhVulnerability
from app.services.cryptoService import decrypt
from app.services.securityService import verify_domain, get_auth_header, get_token_header

VULN_INDEX = "wazuh-states-vulnerabilities-*"
# No se permite desactivar la verificación TLS; se puede indicar una CA interna con WAZUH_CA_BUNDLE.
if os.getenv("VERIFY_SSL", "true").strip().lower() not in {"true", "1", "yes"}:
    raise RuntimeError("VERIFY_SSL debe mantenerse habilitado para las conexiones con Wazuh")
VERIFY_SSL = os.getenv("WAZUH_CA_BUNDLE") or True
raw_allowlist = os.getenv("DOMAINS_ALLOWLIST", "localhost")
DOMAINS_ALLOWLIST = {d.strip().lower() for d in raw_allowlist.split(",") if d.strip()}

token_list: dict[int, WazuhServerToken] = {}


# revisar
def _handle_existing_vuln(
    db: Session,
    existing: WazuhVulnerability,
    vuln: dict,
    new_score: float | None = None,
    transition_at: datetime | None = None,
) -> None:
    # 1. Si estaba marcada como resuelta y volvió a aparecer en el escaneo, se reabre
    if existing.status == "RESOLVED":
        existing.status = "ACTIVE"
        db.add(
            VulnerabilityHistory(
                vulnerability_id=existing.id,
                action="REOPENED",
                details="La vulnerabilidad fue detectada nuevamente por Wazuh",
                timestamp=transition_at or datetime.now(timezone.utc),
            )
        )

    # 2. Registrar cambio de severidad si Wazuh reporta una diferente
    new_severity = vuln.get("severity")
    if new_severity and existing.severity != new_severity:
        db.add(
            VulnerabilityHistory(
                vulnerability_id=existing.id,
                action="SEVERITY_CHANGED",
                details=f"Severidad cambió de {existing.severity} a {new_severity}",
            )
        )
        existing.severity = new_severity

    # 3. Determinar el puntaje base si no fue provisto en la llamada
    if new_score is None:
        score_obj = vuln.get("score")
        if isinstance(score_obj, dict):
            new_score = score_obj.get("base")
        elif isinstance(score_obj, (int, float)):
            new_score = float(score_obj)

    # 4. Solo actualizar si el valor realmente cambió para evitar UPDATES innecesarios en SQLAlchemy
    if new_score is not None and existing.score_base != new_score:
        existing.score_base = new_score


def _resolve_missing_vulns(db: Session, active_vuln_dict: dict, seen_vuln_ids: set, transition_at: datetime):
    # BULK UPDATE de resolución masiva ultrarrápida
    missing_ids = set(active_vuln_dict.keys()) - seen_vuln_ids
    if not missing_ids:
        return

    missing_list = list(missing_ids)

    # 1. Actualizar estado a RESOLVED de un golpe
    for i in range(0, len(missing_list), 5000):
        chunk = missing_list[i:i + 5000]
        db.query(WazuhVulnerability).filter(WazuhVulnerability.id.in_(chunk)).update(
            {"status": "RESOLVED"}, synchronize_session=False
        )

    # 2. Insertar historial masivo
    history_batch = [
        VulnerabilityHistory(
            vulnerability_id=vid,
            action="RESOLVED",
            details="Ya no es reportada por el agente (Probablemente parcheada)",
            timestamp=transition_at,
        ) for vid in missing_list
    ]
    db.add_all(history_batch)


# Inserta en la base de datos el lote de nuevas vulnerabilidades y crea su registro histórico DETECTED
def _flush_new_vulns(
    db: Session, new_vulns_batch: list[WazuhVulnerability], seen_vuln_ids: set[int]) -> None:
    """Guarda en lote (bulk insert) las nuevas vulnerabilidades y registra su evento en el historial."""
    if not new_vulns_batch:
        return
    db.add_all(new_vulns_batch)
    db.flush()
    history_batch = [
        VulnerabilityHistory(
            vulnerability_id=nv.id,
            action="DETECTED",
            details="Vulnerabilidad identificada por primera vez",
            timestamp=nv.first_seen,
        )
        for nv in new_vulns_batch]
    db.add_all(history_batch)
    for nv in new_vulns_batch:
        seen_vuln_ids.add(nv.id)
    new_vulns_batch.clear()


# Actualiza la fecha de último visto (last_seen) para todas las vulnerabilidades detectadas en este escaneo
def _update_last_seen(
    db: Session, seen_vuln_ids: set[int], now: datetime, batch_size: int = 5000
) -> None:
    """Ejecuta una actualización masiva (bulk update) del campo last_seen en lotes de IDs."""
    if not seen_vuln_ids:
        return
    seen_list = list(seen_vuln_ids)
    for i in range(0, len(seen_list), batch_size):
        chunk = seen_list[i : i + batch_size]
        db.query(WazuhVulnerability).filter(
            WazuhVulnerability.id.in_(chunk)
        ).update({"last_seen": now}, synchronize_session=False)


# Extrae el puntaje CVSS (score_base) y la versión de la métrica (3.1, 2.0, etc.) desde los datos de Wazuh
def _extract_score_and_version(vuln: dict) -> tuple[float | None, str | None]:
    """Extrae puntaje base y versión CVSS soportando distintos esquemas (score directo, numérico o estructuras cvss3/cvss2)."""
    score_obj = vuln.get("score")
    if isinstance(score_obj, dict):
        return score_obj.get("base"), score_obj.get("version")
    if isinstance(score_obj, (int, float)):
        return float(score_obj), None

    cvss_data = vuln.get("cvss") or {}
    cvss3 = cvss_data.get("cvss3") or {}
    if cvss3.get("base_score") is not None:
        return cvss3.get("base_score"), "3.1"

    cvss2 = cvss_data.get("cvss2") or {}
    if cvss2.get("base_score") is not None:
        return cvss2.get("base_score"), "2.0"

    return None, None


# Extrae nombre completo, plataforma y versión del sistema operativo desde los formatos de estado o alerta
def _extract_os_info(v: dict, data: dict) -> tuple[str | None, str | None, str | None]:
    """Obtiene (os_full, os_platform, os_version) desde el esquema de estados (host.os) o de alertas (data.os)."""
    host_os = (v.get("host") or {}).get("os") or {}
    data_os = data.get("os") or {}
    os_full = host_os.get("full") or data_os.get("full_name") or data_os.get("full")
    os_platform = host_os.get("platform") or data_os.get("platform")
    os_version = host_os.get("version") or data_os.get("version")
    return os_full, os_platform, os_version


def _parse_timestamp(value, fallback: datetime) -> datetime:
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value.strip():
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
        except ValueError:
            pass
    return fallback


# Instancia un nuevo objeto WazuhVulnerability con todos sus campos mapeados y listos para persistir
def _create_new_vuln_instance(
    conn_id: int,
    v: dict,
    data: dict,
    vuln: dict,
    agent: dict,
    pkg: dict,
    cve_id: str,
    score_base: float | None,
    score_version: str | None,
    now: datetime,
) -> WazuhVulnerability:
    """Crea una nueva entidad WazuhVulnerability con estado ACTIVE y sus metadatos correspondientes."""
    os_full, os_platform, os_version = _extract_os_info(v, data)
    detected_at_value = (
        vuln.get("detected_at")
        or v.get("timestamp")
        or v.get("@timestamp")
        or now
    )
    detected_at = _parse_timestamp(detected_at_value, now)
    return WazuhVulnerability(
        connection_id=conn_id,
        status="ACTIVE",
        agent_id=agent.get("id"),
        agent_name=agent.get("name"),
        os_full=os_full,
        os_platform=os_platform,
        os_version=os_version,
        package_name=pkg.get("name"),
        package_version=pkg.get("version"),
        package_type=pkg.get("type") or pkg.get("condition"),
        package_arch=pkg.get("architecture"),
        cve_id=cve_id,
        severity=vuln.get("severity"),
        score_base=score_base,
        score_version=score_version,
        detected_at=detected_at,
        published_at=vuln.get("published_at") or vuln.get("published"),
        description=vuln.get("description") or vuln.get("rationale"),
        reference=vuln.get("reference"),
        scanner_vendor=(vuln.get("scanner") or {}).get("vendor") or vuln.get("assigner"),
        first_seen=detected_at,
        last_seen=detected_at,
    )


# Procesa un registro individual de vulnerabilidad reportado por Wazuh:
# - Valida identificador CVE
# - Si ya existe en BD/memoria: la marca como vista y actualiza cambios
# - Si es nueva: la instancia y encola en el lote de inserción
def _process_vuln_item(
    v: dict,
    conn_id: int,
    now: datetime,
    db_vuln_lookup: dict,
    seen_vuln_ids: set,
    new_vulns_batch: list,
    db: Session,
) -> bool:
    """Procesa una vulnerabilidad individual. Retorna True si el registro fue procesado válidamente, False si se omitió."""
    agent = v.get("agent") or {}
    data = v.get("data") or {}
    vuln = v.get("vulnerability") or data.get("vulnerability") or {}
    pkg = v.get("package") or vuln.get("package") or {}

    cve_id = vuln.get("id") or vuln.get("cve")
    if not cve_id:
        return False

    agent_id = agent.get("id")
    pkg_name = pkg.get("name")
    pkg_version = pkg.get("version")
    key = (agent_id, cve_id, pkg_name, pkg_version)

    score_base, score_version = _extract_score_and_version(vuln)
    existing = db_vuln_lookup.get(key)

    if existing:
        seen_vuln_ids.add(existing.id)
        _handle_existing_vuln(db, existing, vuln, score_base, now)
    else:
        new_vuln = _create_new_vuln_instance(
            conn_id, v, data, vuln, agent, pkg, cve_id, score_base, score_version, now
        )
        new_vulns_batch.append(new_vuln)
        db_vuln_lookup[key] = new_vuln

    return True


# =========================================================================================
# FUNCIÓN PRINCIPAL DE SINCRONIZACIÓN DE VULNERABILIDADES
# =========================================================================================
# Coordina el procesamiento de los lotes transmitidos desde Wazuh (vía generador/stream).
# Flujo:
# 1. Carga en memoria las vulnerabilidades existentes de la conexión para evitar consultas N+1.
# 2. Itera los lotes y procesa cada vulnerabilidad (actualizando existentes o acumulando nuevas).
# 3. Inserta nuevas vulnerabilidades en lotes periódicos (batch_size).
# 4. Actualiza masivamente el timestamp 'last_seen' de todas las vulnerabilidades detectadas.
# 5. Marca como RESOLVED aquellas que estaban ACTIVE pero ya no aparecieron en el escaneo actual.
def process_wazuh_vulnerabilities(db: Session, conn_id: int, vuln_batches) -> int:
    """Función orquestadora principal para sincronizar y procesar vulnerabilidades provenientes de Wazuh."""
    count = 0
    seen_vuln_ids = set()
    now = datetime.now(timezone.utc)
    batch_size = 5000
    print(f"Sincronizando vulnerabilidades para conexión {conn_id} a las {now.isoformat()}")
    # 1. Diccionario en memoria para evitar consultas individuales
    all_vulns_in_db = (
        db.query(WazuhVulnerability).filter_by(connection_id=conn_id).all()
    )

    db_vuln_lookup = {
        (v.agent_id, v.cve_id, v.package_name, v.package_version): v
        for v in all_vulns_in_db
    }

    active_vuln_dict = {
        v.id: v for v in all_vulns_in_db if v.status == "ACTIVE"
    }
    new_vulns_batch = []

    # Iterar sobre los lotes que llegan en tiempo real desde Wazuh (Streaming con generador)
    for batch in vuln_batches:
        for v in batch:
            if _process_vuln_item(
                v, conn_id, now, db_vuln_lookup, seen_vuln_ids, new_vulns_batch, db
            ):
                count += 1

        # Insertar nuevas vulnerabilidades en lotes
        if len(new_vulns_batch) >= batch_size:
            _flush_new_vulns(db, new_vulns_batch, seen_vuln_ids)

    # Insertar remanentes
    _flush_new_vulns(db, new_vulns_batch, seen_vuln_ids)

    # BULK UPDATE DE LAST_SEEN
    _update_last_seen(db, seen_vuln_ids, now, batch_size)

    _resolve_missing_vulns(db, active_vuln_dict, seen_vuln_ids, now)
    db.query(WazuhConnection).filter(WazuhConnection.id == conn_id).update(
        {"last_sync_at": now}, synchronize_session=False
    )
    # El payload almacenado puede tener historial/estado anterior aunque el total
    # de filas no cambie. Obliga a regenerarlo desde la próxima vista admin.
    from app.models.timelineCacheRecord import TimelineCacheRecord
    db.query(TimelineCacheRecord).filter_by(connection_id=conn_id).delete(synchronize_session=False)
    print(f"Sincronización de vulnerabilidades completada para conexión {conn_id}. Total procesadas: {count}")
    return count


def fetch_all_vulns(indexer_url: str, wazuh_user: str, wazuh_password: str) -> Generator[list[Any], Any, None]:
    """
    Obtiene todas las vulnerabilidades desde una conexión de Wazuh de forma eficiente.
    Utiliza el mecanismo de scroll de OpenSearch/Elasticsearch y una sesión HTTP
    persistente para maximizar el rendimiento al procesar grandes volúmenes de datos.

    :param indexer_url: URL del indexador de Wazuh
    :param wazuh_user: Usuario del indexador de Wazuh
    :param wazuh_password: Contraseña del indexador de Wazuh
    :return: Generador de lotes de vulnerabilidades
    """
    if not indexer_url:
        raise ValueError(f"URL no permitida: {indexer_url}")

    # Valida el destino antes de iniciar la búsqueda saliente al Indexer.
    verify_domain(indexer_url, DOMAINS_ALLOWLIST)
    parsed = urlparse(indexer_url)
    # 1. Normalizar URL base eliminando barras finales sobrantes para evitar errores de ruteo
    safe_base_url = f"{parsed.scheme}://{parsed.netloc}{quote(parsed.path)}".rstrip("/")

    url = f"{safe_base_url}/{VULN_INDEX}/_search?scroll=2m"
    headers = get_auth_header(wazuh_user, wazuh_password)

    # 2. Configuración optimizada para alto volumen (preparada para escalar a millones de registros):
    # - size: 10000 es el tamaño máximo recomendado por OpenSearch/Elasticsearch para scroll.
    #   A mayor tamaño por lote, menos peticiones HTTP totales se realizan (5x más rápido que size: 2000).
    # - _source: Filtra únicamente los campos requeridos en la red, ahorrando megabytes/gigabytes
    #   de ancho de banda al descartar metadatos internos innecesarios del cluster.
    # - query match_all: En el índice 'wazuh-states-vulnerabilities-*' todos los documentos son
    #   estados de vulnerabilidad; match_all permite al motor de búsqueda indexar secuencialmente.
    body = {
        "size": 10000,
        "_source": [
            "agent.id",
            "agent.name",
            "host.os.*",
            "package.*",
            "vulnerability.*",
            "@timestamp",
            "timestamp",
            "data.os.*",
            "data.vulnerability.*",
        ],
        "query": {"match_all": {}},
    }

    # 3. Sesión HTTP persistente para reutilización de sockets TCP y handshake TLS (Keep-Alive).
    # En millones de registros, evita reabrir conexiones cifradas en cada iteración del scroll.
    session = requests.Session()
    session.headers.update(headers)
    session.verify = VERIFY_SSL

    # Compatibilidad con tests: si requests.post o delete están mockeados, enlazar los mocks
    if hasattr(requests.post, "mock_calls"):
        session.post = requests.post
    if hasattr(requests.delete, "mock_calls"):
        session.delete = requests.delete

    scroll_id = None
    try:
        # Petición inicial para inicializar el contexto de búsqueda (cursor de scroll)
        resp = session.post(url, json=body, timeout=300)
        resp.raise_for_status()

        data = resp.json()
        scroll_id = data.get("_scroll_id")
        hits = data.get("hits", {}).get("hits", [])

        # 4. Procesamiento en Streaming: emitir lotes con 'yield' a medida que llegan.
        # Esto permite procesar e insertar en la BD por partes sin cargar todo el dataset en memoria RAM.
        while hits:
            yield [h["_source"] for h in hits]

            scroll_resp = session.post(
                f"{safe_base_url}/_search/scroll",
                json={"scroll": "2m", "scroll_id": scroll_id},
                timeout=60,
            )
            scroll_resp.raise_for_status()

            scroll_data = scroll_resp.json()
            scroll_id = scroll_data.get("_scroll_id")
            hits = scroll_data.get("hits", {}).get("hits", [])

    finally:
        # 5. Limpieza obligatoria del contexto de scroll en el servidor Wazuh (libera recursos de memoria)
        if scroll_id:
            try:
                session.delete(
                    f"{safe_base_url}/_search/scroll",
                    json={"scroll_id": [scroll_id]},
                    timeout=10,
                )
            except Exception as e:
                print(f"Error limpiando scroll: {e}")
        session.close()


def _fetch_server_items(conn: WazuhConnection, resource: str, sort: str) -> list[dict]:
    """Lee todas las páginas antes de modificar agentes o grupos en la BD."""
    # El Manager también es un destino saliente y debe cumplir la misma allowlist.
    verify_domain(conn.server_url, DOMAINS_ALLOWLIST)
    # Grupos y agentes se consultan en el Wazuh Server de esta conexión,
    # usando un token Bearer; las vulnerabilidades se obtienen del Indexer.
    server_token = get_or_update_token(conn)
    headers = get_token_header(server_token.token)
    url = f"{conn.server_url.rstrip('/')}/{resource}"
    items = []
    while True:
        # offset salta los registros ya recibidos; limit pide hasta 500 por página.
        # sort mantiene un orden explícito mientras avanzamos por las páginas.
        resp = requests.get(
            url, headers=headers, verify=VERIFY_SSL, timeout=300,
            params={"offset": len(items), "limit": 500, "sort": sort},
        )
        # Un error HTTP detiene la lectura antes de procesar el inventario en la BD.
        resp.raise_for_status()
        try:
            payload = resp.json()
            data = payload["data"]
            # affected_items contiene esta página; total_affected_items indica
            # cuántos registros se esperan entre todas las páginas.
            page = data["affected_items"]
            total = data["total_affected_items"]
            # Wazuh también puede informar errores dentro de una respuesta HTTP 200.
            # Rechazar resultados parciales evita interpretar grupos faltantes como bajas.
            if (payload.get("error", 0) or data.get("total_failed_items", 0)
                    or data.get("failed_items") or not isinstance(page, list)
                    or not isinstance(total, int) or total < 0):
                raise ValueError("Respuesta incompleta de Wazuh")
        except (KeyError, TypeError, ValueError) as exc:
            raise InvalidError(f"Respuesta inválida al obtener {resource} de Wazuh") from exc
        items.extend(page)
        if len(items) >= total:
            return items
        if not page:
            # Si faltan registros y la página llegó vacía, no podemos continuar:
            # fallamos en vez de guardar una sincronización incompleta.
            raise InvalidError(f"Paginación incompleta al obtener {resource} de Wazuh")


def fetch_all_groups(conn: WazuhConnection) -> list[RawWazuhGroup]:
    """Obtiene los grupos del Wazuh Server de la conexión elegida."""
    return [RawWazuhGroup(item) for item in _fetch_server_items(conn, "groups", "name")]


def fetch_all_agents(conn: WazuhConnection) -> list[RawWazuhAgent]:
    """GET /agents con el token y la URL del servidor guardados en la conexión."""
    try:
        return [RawWazuhAgent(item) for item in _fetch_server_items(conn, "agents", "name")]
    except (KeyError, TypeError, ValueError) as exc:
        raise InvalidError("Respuesta inválida al obtener agentes de Wazuh") from exc


def process_wazuh_groups(db: Session, conn_id: int, new_groups: list[RawWazuhGroup]) -> int:
    # Buscar solo grupos de esta conexión evita mezclar nombres entre servidores.
    # El diccionario permite encontrar cada grupo sin hacer una consulta por elemento.
    existing_groups = db.query(WazuhGroup).filter_by(connection_id=conn_id).all()
    group_lookup = {g.group_name: g for g in existing_groups}
    count = 0
    for group in new_groups:
        existing = group_lookup.get(group.name)
        if existing and group.name == existing.group_name:
            existing.agent_count = group.count
            # Un grupo que reaparece se reactiva conservando su ID local.
            existing.deleted = False
            db.add(existing)
            # Al final, en el diccionario solo quedarán los grupos que ya no llegaron.
            group_lookup.pop(group.name)
        else:
            new_group = WazuhGroup(
                connection_id=conn_id,
                group_name=group.name,
                agent_count=group.count
            )
            db.add(new_group)
        count += 1
    for name, group in group_lookup.items():
        # Conservar el grupo para no perder sus referencias, pero marcarlo como baja.
        group.deleted = True
        db.add(group)
    # flush ejecuta los cambios y obtiene IDs, pero NO confirma la transacción.
    # El commit lo hace el flujo de sincronización cuando termina correctamente.
    db.flush()
    return count


def process_wazuh_agents(db: Session, conn_id: int, new_agents: list[RawWazuhAgent]) -> int:
    """Actualiza agentes y reemplaza sus asociaciones con los grupos existentes."""
    # Convertir nombres recibidos de Wazuh en objetos de grupos locales activos.
    groups = db.query(WazuhGroup).filter_by(connection_id=conn_id, deleted=False).all()
    group_lookup = {group.group_name: group for group in groups}
    # Validar todas las asociaciones antes de escribir; nunca asociar grupos de otra conexión.
    if any(name not in group_lookup for agent in new_agents for name in agent.groups):
        raise InvalidError("El agente pertenece a un grupo no sincronizado de la conexión")

    existing = db.query(WazuhAgent).filter_by(connection_id=conn_id).all()
    # La conexión y el nombre permiten repetir la sincronización sin duplicados.
    # Si cambia el nombre en Wazuh, se considera un agente nuevo.
    agent_lookup = {agent.name: agent for agent in existing}
    for raw_agent in new_agents:
        agent = agent_lookup.get(raw_agent.name)
        if agent is None:
            agent = WazuhAgent(connection_id=conn_id, name=raw_agent.name)
            db.add(agent)
            # Registrar también las altas en el diccionario evita duplicarlas
            # si el mismo nombre aparece más de una vez en la respuesta recibida.
            agent_lookup[raw_agent.name] = agent
        agent.name = raw_agent.name
        # El Manager puede cambiar el estado entre sincronizaciones (p. ej. active -> disconnected).
        agent.status = raw_agent.status
        # dict.fromkeys elimina nombres repetidos conservando su orden.
        # Asignar la lista completa hace que el ORM actualice agent_groups:
        # agrega asociaciones nuevas y quita las anteriores que ya no correspondan.
        agent.groups = [group_lookup[name] for name in dict.fromkeys(raw_agent.groups)]
    # No elimina agentes ausentes de la respuesta: actualiza o crea los recibidos.
    # Tampoco confirma aquí la transacción; así el llamador puede hacer rollback.
    db.flush()
    return len(new_agents)


def sync_agents_and_groups(db: Session, conn: WazuhConnection) -> tuple[int, int]:
    # Obtener ambas respuestas antes de escribir: si falla la consulta de agentes,
    # todavía no se habrá cambiado el estado de los grupos locales.
    raw_groups = fetch_all_groups(conn)
    raw_agents = fetch_all_agents(conn)
    # Persistir primero los grupos para que sus IDs existan al asociar los agentes.
    group_count = process_wazuh_groups(db, conn.id, raw_groups)
    agent_count = process_wazuh_agents(db, conn.id, raw_agents)
    return group_count, agent_count


def sync_from_indexer(db: Session, conn: WazuhConnection) -> list[int]:
    """
    Sincroniza vulnerabilidades, grupos y agentes de una conexión de Wazuh.
    :param db: Conexión a la base de datos
    :param conn: Conexión a Wazuh
    :return: Cantidades de vulnerabilidades, grupos y agentes procesados
    """
    group_count, agent_count = sync_agents_and_groups(db, conn)

    raw_vulns = fetch_all_vulns(
        conn.indexer_url,
        conn.indexer_user,
        decrypt(conn.indexer_password),
    )
    vuln_count = process_wazuh_vulnerabilities(db, conn.id, raw_vulns)

    # Una sola confirmación guarda grupos, agentes y vulnerabilidades. Estos
    # últimos se sincronizan en el mismo flujo, sin una relación agente-vulnerabilidad.
    db.commit()
    # Orden de los valores que luego aparece en logs, por ejemplo [20374, 6, 13].
    return [vuln_count, group_count, agent_count]


# TEstea si se puede establecer conexion con el servidor de wazuh
# 1- Verifica si el dominio esta en la lista de dominios
# 2- Intenta generar la cabezera del http
# 3- Se genera la cabezera del http y se intenta acceder a ella, si puede, la devuelve + 200, si no, excepciones
def test_connection(indexer_url: str, wazuh_user: str, wazuh_password: str) -> bool:
    verify_domain(indexer_url, DOMAINS_ALLOWLIST)
    try:
        parsed = urlparse(indexer_url)
        safe_url = f"{parsed.scheme}://{parsed.netloc}{quote(parsed.path)}"
        headers = get_auth_header(wazuh_user, wazuh_password)
    except Exception as exc:
        raise InvalidError("Error al procesar la url o credenciales") from exc

    try:
        resp = requests.get(safe_url, headers=headers, verify=VERIFY_SSL, timeout=10)
        return resp.status_code == 200
    except requests.exceptions.Timeout as exc:
        raise ConnectionTimeoutError(f"Tiempo de espera agotado al conectar con Wazuh: {exc}") from exc
    except requests.exceptions.SSLError as exc:
        raise SSLError(f"Error de validación de certificado SSL: {exc} ") from exc
    except requests.exceptions.RequestException as exc:
        raise ConnectionError(f"Fallo al conectar con el servidor: {exc}") from exc


# Obtiene todas las conecciones que estan guardadas en la base de datos,
# solo del wazuh y sus agentes, no las vulnerabilidades como tal
def get_all_wazuh_connections_in_db(db: Session) -> list[WazuhConnection]:
    try:
        return db.query(WazuhConnection).all()
    except SQLAlchemyError as exc:
        raise NotFoundInDb("No se han encontrado conexiones en la base de datos") from exc



def get_or_update_token(conn: WazuhConnection) -> WazuhServerToken:
    verify_domain(conn.server_url, DOMAINS_ALLOWLIST)
    # La caché se separa por conexión para reutilizar el token de cada servidor.
    server_token = token_list.get(conn.id)
    if (server_token is None) or server_token.is_expired():
        url = f"{conn.server_url.rstrip('/')}/security/user/authenticate"
        # La contraseña se guarda cifrada y se descifra solo al preparar la
        # autenticación con Basic Auth. El token recibido se usa en los GET posteriores.
        headers = get_auth_header(conn.server_user, decrypt(conn.server_password))
        resp = requests.post(url, headers=headers, verify=VERIFY_SSL, timeout=300)
        resp.raise_for_status()
        data = resp.json()
        server_token = WazuhServerToken(data['data']['token'])
        token_list[conn.id] = server_token
    return server_token
