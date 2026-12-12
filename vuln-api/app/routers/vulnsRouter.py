# app/routers/vulns.py
import threading
from datetime import datetime, timezone, timedelta
from typing import Optional
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query, Response
from sqlalchemy import and_, or_, exists
from sqlalchemy.orm import Session, selectinload
from app.core.dbFunctions import DwellDays, TotalAgeDays
from app.core.exceptions import RoleCantDo

from app.db import get_db, SessionLocal
from app.models.wazuhVulnerabilityModel import WazuhVulnerability
from app.models.agentModel import WazuhAgent, agent_groups
from app.models.userGroupsModel import UserGroups
from app.models.wazuhGroupModel import WazuhGroup
from app.models.userModel import User
from app.models.wazuhConnection import WazuhConnection
from app.services.authService import get_current_user
from app.services.cryptoService import decrypt
from app.services.wazuhService import process_wazuh_vulnerabilities, fetch_all_vulns, sync_from_indexer, sync_agents_and_groups

router = APIRouter(prefix="/vulns", tags=["Vulnerabilities"])

# --- Estado de la sincronización en segundo plano ---
# Vive en memoria del proceso (uvicorn corre con un solo worker). Permite que el
# frontend consulte el avance con GET /vulns/sync-status sin esperar a que termine.
_start_lock = threading.Lock()
sync_state = {
    "running": False,
    "started_at": None,
    "finished_at": None,
    "current_connection": None,
    "processed": 0,
    "total": 0,
    "results": [],
}


def _sync_all_connections():
    """Sincroniza todas las conexiones activas usando su PROPIA sesión de BD.

    No puede usar la sesión del request: cuando esto corre en background (o en
    el threadpool de Starlette) el request ya respondió y su sesión se cerró.
    """
    db = None
    try:
        db = SessionLocal()
        conns = db.query(WazuhConnection).filter(WazuhConnection.is_active == True).all()
        sync_state["total"] = len(conns)
        print(f"Sincronizando vulnerabilidades para {len(conns)} conexiones activas a las {datetime.now(timezone.utc).isoformat()}")

        for conn in conns:
            print(f"Sincronizando vulnerabilidades para conexión {conn.name} a las {datetime.now(timezone.utc).isoformat()}")
            sync_state["current_connection"] = conn.name
            try:
                # El servicio confirma la transacción de esta conexión y devuelve
                # [vulnerabilidades procesadas, grupos procesados, agentes procesados].
                count_list = sync_from_indexer(db, conn)
                print(count_list)
                vuln_count = count_list[0]
                group_count = count_list[1] #Cantidad de grupos contados
                sync_state["results"].append({
                    "connection": conn.name,
                    "synced": vuln_count,
                    "groups": group_count,
                    "agents": count_list[2],
                    "ok": True
                })
            except Exception as exc:
                # Revertir esta conexión y registrar el fallo sin detener las siguientes.
                db.rollback()
                print(f"Error al sincronizar conexión {conn.name}: {type(exc).__name__}")
                sync_state["results"].append({
                    "connection": conn.name,
                    "ok": False,
                    "error": "No se pudo sincronizar la conexión con Wazuh",
                })
            finally:
                # processed cuenta conexiones terminadas, no vulnerabilidades.
                # Este mensaje se imprime antes del incremento de la línea siguiente.
                print(f"Sincronización de vulnerabilidades completada para conexión {conn.name}. Total procesadas: {sync_state['processed']}")
                sync_state["processed"] += 1
    finally:
        sync_state.update(
            running=False,
            finished_at=datetime.now(timezone.utc).isoformat(),
            current_connection=None,
        )
        if db is not None:
            db.close()


@router.post("/sync-all")
def sync_all_connections(
    background_tasks: BackgroundTasks,
    response: Response,
    background: bool = Query(False, description="Ejecutar en segundo plano y responder de inmediato (202)"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede sincronizar las vulnerabilidades")

    # Modo asíncrono: responde 202 al instante y evita el 504 de nginx.
    if background:
        with _start_lock:
            if sync_state["running"]:
                return {"status": "already_running"}
            # Marcamos el inicio AHORA (no cuando arranca la tarea) para que el
            # polling del frontend no vea un falso "terminado" en la 1ª consulta.
            sync_state.update(
                running=True,
                started_at=datetime.now(timezone.utc).isoformat(),
                finished_at=None,
                current_connection=None,
                processed=0,
                total=0,
                results=[],
            )
        background_tasks.add_task(_sync_all_connections)
        response.status_code = 202
        return {"status": "started"}

    # Modo síncrono (compatibilidad): espera a terminar y devuelve los resultados.
    conns = db.query(WazuhConnection).filter(WazuhConnection.is_active == True).all()
    results = []

    for conn in conns:
        try:
            # También incluir el inventario de agentes y grupos cuando se solicita
            # la sincronización sin segundo plano. Cada conexión tiene su commit.
            group_count, agent_count = sync_agents_and_groups(db, conn)
            raw_vulns = fetch_all_vulns(
                conn.indexer_url,
                conn.indexer_user,
                decrypt(conn.indexer_password),
            )

            count = process_wazuh_vulnerabilities(db, conn.id, raw_vulns)
            db.commit()
            results.append({"connection": conn.name, "synced": count, "groups": group_count, "agents": agent_count, "ok": True})
        except Exception:
            db.rollback()
            results.append({
                "connection": conn.name,
                "ok": False,
                "error": "No se pudo sincronizar la conexión con Wazuh",
            })

    return results


@router.get("/sync-status")
def get_sync_status(current_user: User = Depends(get_current_user)):
    return sync_state


def _build_search_filters(
    connection_id: Optional[int] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    cve_id: Optional[str] = None,
    agent_name: Optional[str] = None,
    package_name: Optional[str] = None,
    first_seen_since: Optional[datetime] = None,
    first_seen_until: Optional[datetime] = None,
) -> list:
    """Construye y consolida la lista de cláusulas WHERE para los filtros opcionales de búsqueda.
    
    Al acumular las expresiones en una lista y aplicarlas en un único bloque `.filter(*conditions)`,
    se evita clonar el objeto Query en Python y se genera una consulta SQL más limpia y optimizable
    por PostgreSQL en una sola sentencia AND (...).
    """
    filters = []
    # Filtrar por conexión específica de Wazuh
    if connection_id is not None:
        filters.append(WazuhVulnerability.connection_id == connection_id)
    # Filtrar por severidad (búsqueda insensible a mayúsculas/minúsculas)
    if severity:
        filters.append(WazuhVulnerability.severity.ilike(severity))
    # Filtrar por estado exacto (ACTIVE, RESOLVED)
    if status:
        filters.append(WazuhVulnerability.status == status)
    # Búsqueda parcial por identificador CVE (ej: '%CVE-2023%')
    if cve_id:
        filters.append(WazuhVulnerability.cve_id.ilike(f"%{_escape_like(cve_id)}%", escape="\\"))
    # Búsqueda parcial por nombre de agente (ej: '%servidor%')
    if agent_name:
        filters.append(WazuhVulnerability.agent_name.ilike(f"%{_escape_like(agent_name)}%", escape="\\"))
    # Búsqueda parcial por nombre de paquete de software
    if package_name:
        filters.append(WazuhVulnerability.package_name.ilike(f"%{_escape_like(package_name)}%", escape="\\"))
    # Rango de fechas: detectada a partir de cierta fecha/hora
    if first_seen_since:
        filters.append(WazuhVulnerability.first_seen >= first_seen_since)
    # Rango de fechas: detectada antes de cierta fecha/hora
    if first_seen_until:
        filters.append(WazuhVulnerability.first_seen < first_seen_until)
    return filters


def _escape_like(value: str) -> str:
    """Trata los comodines ingresados por el usuario como texto literal."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


# =========================================================================================
# ENDPOINT: Listar vulnerabilidades con filtros, paginación y control de acceso por grupos
# =========================================================================================
# Devuelve las vulnerabilidades detectadas con cálculo de días de permanencia (dwell time)
# y antigüedad total (total age). Soporta paginación por offset/limit y devuelve la cantidad
# total de resultados filtrados en el encabezado HTTP 'X-Total-Count'.
@router.get("")
# Acota entradas y paginación para evitar filtros inválidos o consultas sin límite.
def list_vulns(
    response: Response,
    skip: int = Query(0, ge=0, le=100000, description="Número de registros a omitir (Offset)"),
    limit: int = Query(50, ge=1, le=500, description="Límite de registros por página"),
    connection_id: Optional[int] = Query(None, gt=0),
    severity: Optional[str] = Query(None, min_length=1, max_length=24),
    status: Optional[str] = Query(None, pattern="^(ACTIVE|RESOLVED)$"),
    cve_id: Optional[str] = Query(None, min_length=1, max_length=128),
    agent_name: Optional[str] = Query(None, min_length=1, max_length=128),
    package_name: Optional[str] = Query(None, min_length=1, max_length=128),
    first_seen_since: Optional[datetime] = Query(None),
    first_seen_until: Optional[datetime] = Query(None),
    include_history: bool = Query(False, description="Incluir el historial completo de la vulnerabilidad"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if first_seen_since and first_seen_until and first_seen_since >= first_seen_until:
        raise HTTPException(status_code=422, detail="first_seen_since debe ser anterior a first_seen_until")
    if first_seen_since and first_seen_until and first_seen_until - first_seen_since > timedelta(days=3660):
        raise HTTPException(status_code=422, detail="El rango de fechas no puede superar 10 años")

    print(f"Listando vulnerabilidades con filtros: connection_id={connection_id}, severity={severity}, status={status}, cve_id={cve_id}, agent_name={agent_name}, package_name={package_name}, first_seen_since={first_seen_since}, first_seen_until={first_seen_until}, include_history={include_history}")
    
    # Consulta base: entidad de vulnerabilidad junto a los días de permanencia y antigüedad calculados en SQL
    query = db.query(
        WazuhVulnerability,
        DwellDays(
            WazuhVulnerability.first_seen, WazuhVulnerability.last_seen
        ).label("dwell_time_days"),
        TotalAgeDays(
            WazuhVulnerability.first_seen
        ).label("total_age_days"),
    )

    # 1. Construir lista de filtros opcionales solicitados por el cliente (búsqueda y rangos)
    conditions = _build_search_filters(
        connection_id=connection_id,
        severity=severity,
        status=status,
        cve_id=cve_id,
        agent_name=agent_name,
        package_name=package_name,
        first_seen_since=first_seen_since,
        first_seen_until=first_seen_until,
    )

    # 2. Control de acceso pasivo (RBAC):
    # Los administradores pueden ver todas las vulnerabilidades del sistema.
    # Los usuarios normales sólo pueden ver vulnerabilidades de agentes que pertenezcan a los grupos asignados a su usuario.
    if current_user.role != "admin":
        # Verificación rápida preliminar: si el usuario no tiene ningún grupo asignado,
        # retornamos vacío de inmediato sin necesidad de consultar la tabla de vulnerabilidades.
        user_has_groups = (
            db.query(UserGroups.group_id)
            .filter(UserGroups.user_id == current_user.id)
            .first()
        )
        if not user_has_groups:
            response.headers["X-Total-Count"] = "0"
            response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"
            return []

        # Subconsulta EXISTS correlacionada:
        # En PostgreSQL esto se ejecuta como un 'Semi-Join' de alto rendimiento.
        # No consulta la tabla 'wazuh_vulnerabilities' dentro de la subconsulta,
        # sino que enlaza los agentes de los grupos del usuario con la vulnerabilidad externa.
        visible_agents_subquery = (
            db.query(1)
            .select_from(WazuhAgent)
            .join(agent_groups, agent_groups.c.agent_id == WazuhAgent.id)
            .join(WazuhGroup, WazuhGroup.id == agent_groups.c.group_id)
            .join(UserGroups, UserGroups.group_id == WazuhGroup.id)
            .filter(
                WazuhAgent.connection_id == WazuhVulnerability.connection_id,
                WazuhAgent.name == WazuhVulnerability.agent_name,
                UserGroups.user_id == current_user.id,
                WazuhGroup.deleted.is_(False),
            )
        )
        conditions.append(visible_agents_subquery.exists())

    # 3. Aplicar todas las condiciones acumuladas en un único bloque WHERE
    if conditions:
        query = query.filter(*conditions)

    # 4. Conteo total de coincidencias (requerido para calcular el paginador en el frontend)
    total_count = query.count()
    response.headers["X-Total-Count"] = str(total_count)
    response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"

    # 5. Carga ansiosa (eager loading) del historial:
    # Solo si el cliente lo solicita explícitamente se precarga mediante 'selectinload'
    # para evitar consultas N+1 sobre la tabla de historial.
    if include_history:
        query = query.options(selectinload(WazuhVulnerability.history))

    # 6. Ordenamiento determinista:
    # Ordenar por fecha de última detección descendente y desempate por ID para asegurar
    # que la paginación por offset no duplique ni omita registros entre páginas.
    query = query.order_by(
        WazuhVulnerability.last_seen.desc(),
        WazuhVulnerability.id.desc(),
    )

    # 7. Aplicar ventana de paginación en base de datos (OFFSET y LIMIT)
    results = query.offset(skip).limit(limit).all()

    # 8. Enriquecimiento de grupos de agente para el lote de resultados paginados:
    # Agrupa los agentes únicos de la página actual y consulta sus grupos en una sola llamada,
    # evitando múltiples consultas por fila.
    agent_names_by_connection = {}
    for vulnerability, _, _ in results:
        if vulnerability.agent_name:
            agent_names_by_connection.setdefault(vulnerability.connection_id, set()).add(
                vulnerability.agent_name
            )

    agent_filters = [
        and_(
            WazuhAgent.connection_id == conn_id,
            WazuhAgent.name.in_(agent_names),
        )
        for conn_id, agent_names in agent_names_by_connection.items()
    ]
    groups_by_agent = {}
    if agent_filters:
        agents = (
            db.query(WazuhAgent)
            .options(selectinload(WazuhAgent.groups))
            .filter(or_(*agent_filters))
            .all()
        )
        groups_by_agent = {
            (agent.connection_id, agent.name): sorted(
                group.group_name for group in agent.groups if not group.deleted
            )
            for agent in agents
        }

    print(f"Vulnerabilidades encontradas: {len(results)} de un total de {total_count}")
    return [
        {
            "id": v.id,
            "connection_id": v.connection_id,
            "connection_name": v.connection.name if v.connection else None,
            "status": v.status,
            "agent_id": v.agent_id,
            "agent_name": v.agent_name,
            "agent_groups": groups_by_agent.get((v.connection_id, v.agent_name), []),
            "os_full": v.os_full,
            "os_platform": v.os_platform,
            "os_version": v.os_version,
            "package_name": v.package_name,
            "package_version": v.package_version,
            "package_type": v.package_type,
            "package_arch": v.package_arch,
            "cve_id": v.cve_id,
            "severity": v.severity,
            "score_base": float(v.score_base) if v.score_base else None,
            "score_version": v.score_version,
            "detected_at": v.detected_at,
            "published_at": v.published_at,
            "description": v.description,
            "reference": v.reference,
            "scanner_vendor": v.scanner_vendor,
            "first_seen": v.first_seen,
            "last_seen": v.last_seen,
            "dwell_time_days": dwell,
            "total_age_days": age,
            # El historial solo se renderiza si el frontend lo solicita explícitamente
            "history": [
                {
                    "id": h.id,
                    "action": h.action,
                    "details": h.details,
                    "timestamp": h.timestamp,
                }
                for h in sorted(v.history, key=lambda h: h.timestamp)
            ] if include_history else [],
        }
        for v, dwell, age in results
    ]
