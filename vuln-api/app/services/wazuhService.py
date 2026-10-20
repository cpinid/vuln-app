# app/services/wazuh.py
import os
from datetime import datetime, timezone
from typing import Any, Generator
from urllib.parse import urlparse, quote

import requests
from sqlalchemy.orm import Session

from app.core.exceptions import NotFoundInDb, InvalidError, SSLError, ConnectionTimeoutError
from app.core.wazuhServerToken import WazuhServerToken
from app.models.vulnerabilityHistory import VulnerabilityHistory
from app.models.wazuhConnection import WazuhConnection
from app.models.wazuhGroupModel import WazuhGroup, RawWazuhGroup
from app.models.wazuhVulnerabilityModel import WazuhVulnerability
from app.services.cryptoService import decrypt
from app.services.securityService import verifyDomain, get_auth_header, get_token_header

VULN_INDEX = "wazuh-states-vulnerabilities-*"
VERIFY_SSL = os.getenv("VERIFY_SSL", "True").lower() == "true"
raw_allowlist = os.getenv("DOMAINS_ALLOWLIST", "localhost")
DOMAINS_ALLOWLIST = {d.strip().lower() for d in raw_allowlist.split(",") if d.strip()}

token_list: dict[int, WazuhServerToken] = {}


# revisar
def _handle_existing_vuln(db: Session, existing: WazuhVulnerability, vuln: dict) -> None:
    if existing.status == "RESOLVED":
        existing.status = "ACTIVE"
        db.add(VulnerabilityHistory(
            vulnerability_id=existing.id,
            action="REOPENED",
            details="La vulnerabilidad fue detectada nuevamente por Wazuh",
        ))

    new_severity = vuln.get("severity")
    if existing.severity != new_severity:
        db.add(VulnerabilityHistory(
            vulnerability_id=existing.id,
            action="SEVERITY_CHANGED",
            details=f"Severidad cambió de {existing.severity} a {new_severity}",
        ))
        existing.severity = new_severity

    # LA SOLUCIÓN AL CUELLO DE BOTELLA: 
    # Solo tocamos el objeto si el valor es realmente distinto.
    # Así SQLAlchemy lo mantiene "Limpio" y omite los 15.000 UPDATES fantasma.
    new_score = (vuln.get("score") or {}).get("base")
    if existing.score_base != new_score:
        existing.score_base = new_score


def _resolve_missing_vulns(db: Session, active_vuln_dict: dict, seen_vuln_ids: set):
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
        ) for vid in missing_list
    ]
    db.add_all(history_batch)


# revisar
def process_wazuh_vulnerabilities(db: Session, conn_id: int, vuln_batches) -> int:
    count = 0
    seen_vuln_ids = set()
    now = datetime.now(timezone.utc)

    # 1. Diccionario en memoria
    # Cargar TODAS las vulnerabilidades (Activas y Resueltas) para evitar duplicados
    all_vulns_in_db = db.query(WazuhVulnerability).filter_by(connection_id=conn_id).all()

    db_vuln_lookup = {(v.agent_id, v.cve_id, v.package_name, v.package_version): v for v in all_vulns_in_db}

    # Pero el diccionario de "ausentes" solo debe monitorear las que actualmente están ACTIVAS
    active_vuln_dict = {v.id: v for v in all_vulns_in_db if v.status == "ACTIVE"}
    new_vulns_batch = []
    BATCH_SIZE = 5000

    # Iterar sobre los lotes que llegan en tiempo real desde Wazuh (Streaming)
    for batch in vuln_batches:
        for v in batch:
            agent = v.get("agent", {})
            osinfo = (v.get("host") or {}).get("os") or {}
            pkg = v.get("package", {})
            vuln = v.get("vulnerability", {})

            cve_id = vuln.get("id")
            if not cve_id:
                continue

            agent_id = agent.get("id")
            pkg_name = pkg.get("name")
            pkg_version = pkg.get("version")

            key = (agent_id, cve_id, pkg_name, pkg_version)
            existing = db_vuln_lookup.get(key)

            if existing:
                seen_vuln_ids.add(existing.id)
                # Solo guardamos el ID para actualizar el tiempo más tarde
                _handle_existing_vuln(db, existing, vuln)
            else:
                detected_at = vuln.get("detected_at") or now
                new_vuln = WazuhVulnerability(
                    connection_id=conn_id,
                    status="ACTIVE",
                    agent_id=agent_id,
                    agent_name=agent.get("name"),
                    os_full=osinfo.get("full"),
                    os_platform=osinfo.get("platform"),
                    os_version=osinfo.get("version"),
                    package_name=pkg_name,
                    package_version=pkg_version,
                    package_type=pkg.get("type"),
                    package_arch=pkg.get("architecture"),
                    cve_id=cve_id,
                    severity=vuln.get("severity"),
                    score_base=(vuln.get("score") or {}).get("base"),
                    score_version=(vuln.get("score") or {}).get("version"),
                    detected_at=detected_at,
                    published_at=vuln.get("published_at"),
                    description=vuln.get("description"),
                    reference=vuln.get("reference"),
                    scanner_vendor=(vuln.get("scanner") or {}).get("vendor"),
                    first_seen=detected_at,
                    last_seen=detected_at,
                )
                new_vulns_batch.append(new_vuln)

            count += 1

        # Insertar nuevas vulnerabilidades en lotes
        if len(new_vulns_batch) >= BATCH_SIZE:
            db.add_all(new_vulns_batch)
            db.flush()
            history_batch = [
                VulnerabilityHistory(vulnerability_id=nv.id, action="DETECTED",
                                     details="Vulnerabilidad identificada por primera vez")
                for nv in new_vulns_batch
            ]
            db.add_all(history_batch)
            for nv in new_vulns_batch:
                seen_vuln_ids.add(nv.id)
            new_vulns_batch.clear()

    # Insertar remanentes
    if new_vulns_batch:
        db.add_all(new_vulns_batch)
        db.flush()
        history_batch = [
            VulnerabilityHistory(vulnerability_id=nv.id, action="DETECTED",
                                 details="Vulnerabilidad identificada por primera vez")
            for nv in new_vulns_batch
        ]
        db.add_all(history_batch)
        for nv in new_vulns_batch:
            seen_vuln_ids.add(nv.id)

    # BULK UPDATE DE LAST_SEEN (LA CLAVE DEL RENDIMIENTO)
    # Actualiza las 15,000 fechas en una sola query masiva en lugar de 15,000 queries pequeñas
    if seen_vuln_ids:
        seen_list = list(seen_vuln_ids)
        for i in range(0, len(seen_list), BATCH_SIZE):
            chunk = seen_list[i:i + BATCH_SIZE]
            db.query(WazuhVulnerability).filter(WazuhVulnerability.id.in_(chunk)).update(
                {"last_seen": now}, synchronize_session=False
            )

    _resolve_missing_vulns(db, active_vuln_dict, seen_vuln_ids)
    return count


def fetch_all_vulns(indexer_url: str, wazuh_user: str, wazuh_password: str) -> Generator[list[Any], Any, None]:
    """
    Obtiene todas las vulnerabilidades desde una conexión de Wazuh.

    No modifica la base de datos, para eso usar sync_all_vulns.
    :param indexer_url: URL del indexador de Wazuh
    :param wazuh_user: Usuario del indexador de Wazuh
    :param wazuh_password: Contraseña del indexador de Wazuh
    :return: Generador de vulnerabilidades
    """
    if not indexer_url:
        raise ValueError(f"URL no permitida: {indexer_url}")

    parsed = urlparse(indexer_url)
    safe_base_url = f"{parsed.scheme}://{parsed.netloc}{quote(parsed.path)}"

    url = f"{safe_base_url}/{VULN_INDEX}/_search?scroll=2m"
    headers = get_auth_header(wazuh_user, wazuh_password)
    body = {
        "size": 5000,  # Descarga de a 5000
        "_source": True,
        "query": {"match_all": {}}
    }

    scroll_id = None
    try:
        resp = requests.post(url, json=body, headers=headers, verify=VERIFY_SSL, timeout=300)
        resp.raise_for_status()

        data = resp.json()
        scroll_id = data.get("_scroll_id")
        hits = data.get("hits", {}).get("hits", [])

        while hits:
            # YIELD: Rendimos el lote actual inmediatamente a la memoria, sin acumular
            yield [h["_source"] for h in hits]

            scroll_resp = requests.post(
                f"{safe_base_url}/_search/scroll",
                json={"scroll": "2m", "scroll_id": scroll_id},
                headers=headers,
                verify=VERIFY_SSL,
                timeout=60
            )
            scroll_resp.raise_for_status()

            scroll_data = scroll_resp.json()
            scroll_id = scroll_data.get("_scroll_id")
            hits = scroll_data.get("hits", {}).get("hits", [])

    finally:
        if scroll_id:
            try:
                requests.delete(
                    f"{safe_base_url}/_search/scroll",
                    json={"scroll_id": [scroll_id]},
                    headers=headers,
                    verify=VERIFY_SSL,
                    timeout=10
                )
            except Exception as e:
                print(f"Error limpiando scroll: {e}")


def fetch_all_groups(conn: WazuhConnection) -> list[RawWazuhGroup]:
    """
    Obtiene todas las vulnerabilidades desde una conexión de Wazuh.

    No modifica la base de datos, para eso usar sync_all_vulns.
    :param conn: Conexión a Wazuh
    :return: Generador de vulnerabilidades
    """
    server_token = get_or_update_token(conn)
    headers = get_token_header(server_token.token)
    url = f"{conn.server_url}/groups"
    resp = requests.get(url, headers=headers, verify=VERIFY_SSL, timeout=300)
    resp.raise_for_status()
    data = resp.json()
    return list(map(RawWazuhGroup, data['data']['affected_items']))


def process_wazuh_groups(db: Session, conn_id: int, new_groups: list[RawWazuhGroup]) -> int:
    existing_groups = db.query(WazuhGroup).filter_by(connection_id=conn_id).all()
    group_lookup = {g.name: g for g in existing_groups}
    count = 0
    for group in new_groups:
        existing = group_lookup.get(group.name)
        if existing and group.name == existing.name:
            existing.agent_count = group.count
            db.add(existing)
            group_lookup.pop(group.name)
        else:
            new_group = WazuhGroup(
                connection_id=conn_id,
                name=group.name,
                agent_count=group.count
            )
            db.add(new_group)
        count += 1
    for name, group in group_lookup.items():
        group.deleted = True
        db.add(group)
    db.flush()
    return count


def sync_from_indexer(db: Session, conn: WazuhConnection) -> list[int]:
    """
    Sincroniza todas las vulnerabilidades y grupos de agentes desde una conexión de Wazuh a la base de datos.
    :param db: Conexión a la base de datos
    :param conn: Conexión a Wazuh
    :return: Lista de cantidad de vulnerabilidades añadidas, y cantidad de grupos añadidos
    """
    raw_groups = fetch_all_groups(conn)
    group_count = process_wazuh_groups(db, conn.id, raw_groups)

    raw_vulns = fetch_all_vulns(
        conn.indexer_url,
        conn.indexer_user,
        decrypt(conn.indexer_password),
    )
    vuln_count = process_wazuh_vulnerabilities(db, conn.id, raw_vulns)

    db.commit()
    return [vuln_count, group_count]


# TEstea si se puede establecer conexion con el servidor de wazuh
# 1- Verifica si el dominio esta en la lista de dominios
# 2- Intenta generar la cabezera del http
# 3- Se genera la cabezera del http y se intenta acceder a ella, si puede, la devuelve + 200, si no, excepciones
def test_connection(indexer_url: str, wazuh_user: str, wazuh_password: str) -> bool:
    verifyDomain(indexer_url, DOMAINS_ALLOWLIST)
    try:
        parsed = urlparse(indexer_url)
        safe_url = f"{parsed.scheme}://{parsed.netloc}{quote(parsed.path)}"
        headers = get_auth_header(wazuh_user, wazuh_password)
    except Exception as exc:
        raise InvalidError(f"Error al procesar la url o credenciales") from exc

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
def getAllWazuhConnectionsInDb(db: Session):
    try:
        return db.query(WazuhConnection).all()
    except:
        raise NotFoundInDb(f"No se han encontrado conexiones en la base de datos")


def get_or_update_token(conn: WazuhConnection) -> WazuhServerToken:
    server_token = token_list.get(conn.id)
    if (server_token is None) or server_token.is_expired():
        url = f"{conn.server_url}/security/user/authenticate"
        headers = get_auth_header(conn.server_user, decrypt(conn.server_password))
        resp = requests.post(url, headers=headers, verify=VERIFY_SSL, timeout=300)
        resp.raise_for_status()
        data = resp.json()
        server_token = WazuhServerToken(data['data']['token'])
        token_list[conn.id] = server_token
    return server_token
