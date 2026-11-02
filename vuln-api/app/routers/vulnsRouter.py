# app/routers/vulns.py
import threading
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, BackgroundTasks, Depends, Query, Response
from sqlalchemy import and_, or_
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
            except Exception as e:
                # Revertir esta conexión y registrar el fallo sin detener las siguientes.
                db.rollback()
                print(f"Error al sincronizar conexión {conn.name}: {str(e)}")
                sync_state["results"].append({"connection": conn.name, "ok": False, "error": str(e)})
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
        raise RoleCantDo(f"Solo un administrador puede sincronizar las vulnerabilidades")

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
        except Exception as e:
            db.rollback()
            results.append({"connection": conn.name, "ok": False, "error": str(e)})

    return results


@router.get("/sync-status")
def get_sync_status(current_user: User = Depends(get_current_user)):
    return sync_state

@router.get("")
def list_vulns(
    response: Response,
    skip: int = Query(0, ge=0, description="Número de registros a omitir (Offset)"),
    limit: int = Query(50, ge=0, le=1000, description="Límite de registros por página"),
    connection_id: Optional[int] = None,
    severity: Optional[str] = None,
    status: Optional[str] = None,
    cve_id: Optional[str] = None,
    agent_name: Optional[str] = None,
    first_seen_since: Optional[datetime] = None,
    first_seen_until: Optional[datetime] = None,
    include_history: bool = Query(False, description="Incluir el historial completo de la vulnerabilidad"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    print(f"Listando vulnerabilidades con filtros: connection_id={connection_id}, severity={severity}, status={status}, cve_id={cve_id}, agent_name={agent_name}, first_seen_since={first_seen_since}, first_seen_until={first_seen_until}, include_history={include_history}")
    query = db.query(
        WazuhVulnerability,
        DwellDays(
            WazuhVulnerability.first_seen, WazuhVulnerability.last_seen
        ).label("dwell_time_days"),
        TotalAgeDays(
            WazuhVulnerability.first_seen
        ).label("total_age_days"),
    )

    # Limitar las vulnerabilidades de usuarios normales a los grupos que tienen
    # asignados. Se correlaciona por conexión y nombre porque WazuhVulnerability
    # guarda el ID externo de Wazuh, mientras agents.id es un ID local.
    if current_user.role != "admin":
        visible_vulnerability_ids = (
            db.query(WazuhVulnerability.id)
            .join(
                WazuhAgent,
                and_(
                    WazuhAgent.connection_id == WazuhVulnerability.connection_id,
                    WazuhAgent.name == WazuhVulnerability.agent_name,
                ),
            )
            .join(agent_groups, agent_groups.c.agent_id == WazuhAgent.id)
            .join(WazuhGroup, WazuhGroup.id == agent_groups.c.group_id)
            .join(UserGroups, UserGroups.group_id == WazuhGroup.id)
            .filter(
                UserGroups.user_id == current_user.id,
                WazuhGroup.deleted.is_(False),
            )
        )
        query = query.filter(WazuhVulnerability.id.in_(visible_vulnerability_ids))

    # Aplicar filtros de búsqueda
    if connection_id:
        query = query.filter(WazuhVulnerability.connection_id == connection_id)
    if severity:
        query = query.filter(WazuhVulnerability.severity.ilike(severity))
    if status:
        query = query.filter(WazuhVulnerability.status == status)
    if cve_id:
        query = query.filter(WazuhVulnerability.cve_id.ilike(f"%{cve_id}%"))
    if agent_name:
        query = query.filter(WazuhVulnerability.agent_name.ilike(f"%{agent_name}%"))
    if first_seen_since:
        query = query.filter(WazuhVulnerability.first_seen >= first_seen_since)
    if first_seen_until:
        query = query.filter(WazuhVulnerability.first_seen < first_seen_until)
    # Calcular el total de elementos antes de paginar para informar al frontend
    total_count = query.count()
    response.headers["X-Total-Count"] = str(total_count)
    response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"

    # El historial solo se carga si el cliente lo pide, y cuando lo pide se
    # precarga con selectinload (1 query extra) en vez de N+1 lazy loads.
    if include_history:
        query = query.options(selectinload(WazuhVulnerability.history))

    # Orden estable: sin ORDER BY la paginación por offset es impredecible
    # (filas que se repiten o desaparecen entre páginas).
    query = query.order_by(
        WazuhVulnerability.last_seen.desc(),
        WazuhVulnerability.id.desc(),
    )

    # Aplicar paginación a nivel de base de datos
    results = query.offset(skip).limit(limit).all()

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
