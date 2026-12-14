from datetime import datetime
from threading import Lock
from urllib.parse import quote, urlparse

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
import requests
from sqlalchemy import and_, func
from sqlalchemy.orm import Session, selectinload

from app.db import SessionLocal, get_db
from app.models.timelineCacheRecord import TimelineCacheRecord
from app.models.agentModel import WazuhAgent, agent_groups
from app.models.userGroupsModel import UserGroups
from app.models.wazuhGroupModel import WazuhGroup
from app.models.userModel import User
from app.models.wazuhConnection import WazuhConnection
from app.models.wazuhVulnerabilityModel import WazuhVulnerability
from app.services.authService import get_current_user
from app.services.cryptoService import decrypt
from app.services.securityService import get_auth_header, verify_domain
from app.services.wazuhService import DOMAINS_ALLOWLIST, VERIFY_SSL, VULN_INDEX, fetch_all_vulns, process_wazuh_vulnerabilities
from app.routers.vulnsRouter import _apply_group_scope

router = APIRouter(prefix="/timeline/cache", tags=["Timeline cache"])
BATCH_SIZE = 5000
CONNECTION_NOT_FOUND = "Conexión no encontrada"
_jobs: dict[int, dict] = {}
_jobs_lock = Lock()


def _iso(value):
    return value.isoformat() if value else None


def _record_payload(vuln):
    return {
        "id": vuln.id,
        "connection_id": vuln.connection_id,
        "status": vuln.status,
        "agent_id": vuln.agent_id,
        "agent_name": vuln.agent_name,
        "os_full": vuln.os_full,
        "os_platform": vuln.os_platform,
        "os_version": vuln.os_version,
        "package_name": vuln.package_name,
        "package_version": vuln.package_version,
        "package_type": vuln.package_type,
        "package_arch": vuln.package_arch,
        "cve_id": vuln.cve_id,
        "severity": vuln.severity,
        "score_base": float(vuln.score_base) if vuln.score_base is not None else None,
        "score_version": vuln.score_version,
        "detected_at": _iso(vuln.detected_at),
        "first_seen": _iso(vuln.first_seen),
        "last_seen": _iso(vuln.last_seen),
        "history": [
            {"id": event.id, "action": event.action, "details": event.details, "timestamp": _iso(event.timestamp)}
            for event in sorted(vuln.history, key=lambda item: item.timestamp or datetime.min)
        ],
    }


def _scoped_source_query(db: Session, connection_id: int, user: User):
    query = db.query(WazuhVulnerability).filter(WazuhVulnerability.connection_id == connection_id)
    return _apply_group_scope(query, user, db)


def _apply_selected_groups(query, db: Session, connection_id: int, user: User, group_ids: list[int]):
    if not group_ids:
        return query
    allowed = db.query(WazuhGroup.id).filter(
        WazuhGroup.connection_id == connection_id,
        WazuhGroup.deleted.is_(False),
    )
    if user.role != "admin":
        allowed = allowed.join(UserGroups, UserGroups.group_id == WazuhGroup.id).filter(
            UserGroups.user_id == user.id
        )
    allowed_ids = allowed.filter(WazuhGroup.id.in_(group_ids)).subquery()
    matching_agent = (
        db.query(1)
        .select_from(WazuhAgent)
        .join(agent_groups, agent_groups.c.agent_id == WazuhAgent.id)
        .filter(
            WazuhAgent.connection_id == connection_id,
            WazuhAgent.name == WazuhVulnerability.agent_name,
            agent_groups.c.group_id.in_(db.query(allowed_ids.c.id)),
        )
    )
    return query.filter(matching_agent.exists())


def _indexer_has_new_records(db: Session, conn: WazuhConnection, connection_id: int, cached_total: int):
    """Consulta el Indexer y, si hay más registros, los ingesta.

    Devuelve ``(indexer_has_more, source_total)``; ``source_total`` es ``None``
    cuando no hay novedades.
    """
    verify_domain(conn.indexer_url, DOMAINS_ALLOWLIST)
    parsed = urlparse(conn.indexer_url)
    base_url = f"{parsed.scheme}://{parsed.netloc}{quote(parsed.path)}".rstrip("/")
    response = requests.get(
        f"{base_url}/{VULN_INDEX}/_count",
        headers=get_auth_header(conn.indexer_user, decrypt(conn.indexer_password)),
        verify=VERIFY_SSL,
        timeout=30,
    )
    response.raise_for_status()
    indexer_count = int(response.json()["count"])
    if cached_total:
        previous_active = db.query(TimelineCacheRecord.id).filter(
            TimelineCacheRecord.connection_id == connection_id,
            TimelineCacheRecord.status == "ACTIVE",
        ).count()
    else:
        previous_active = db.query(WazuhVulnerability.id).filter(
            WazuhVulnerability.connection_id == connection_id,
            WazuhVulnerability.status == "ACTIVE",
        ).count()
    if indexer_count <= previous_active:
        return False, None

    raw_vulns = fetch_all_vulns(
        conn.indexer_url,
        conn.indexer_user,
        decrypt(conn.indexer_password),
    )
    process_wazuh_vulnerabilities(db, connection_id, raw_vulns)
    db.commit()
    source_total = db.query(WazuhVulnerability.id).filter(
        WazuhVulnerability.connection_id == connection_id
    ).count()
    with _jobs_lock:
        _jobs[connection_id].update(total=source_total)
    return True, source_total


def _copy_missing_records(connection_id: int):
    db = SessionLocal()
    try:
        source_total = db.query(WazuhVulnerability.id).filter(WazuhVulnerability.connection_id == connection_id).count()
        cached_total = db.query(TimelineCacheRecord.id).filter_by(connection_id=connection_id).count()
        indexer_has_more = False
        with _jobs_lock:
            _jobs[connection_id] = {"running": True, "total": source_total, "copied": cached_total, "error": None}

        conn = db.query(WazuhConnection).filter_by(id=connection_id).first()
        if conn and conn.is_active:
            try:
                indexer_has_more, new_total = _indexer_has_new_records(db, conn, connection_id, cached_total)
                if new_total is not None:
                    source_total = new_total
            except Exception as exc:
                db.rollback()
                print(f"No se pudo verificar el Indexer de la conexión {connection_id}: {type(exc).__name__}")

        cached_total = db.query(TimelineCacheRecord.id).filter_by(connection_id=connection_id).count()
        if source_total <= cached_total and not indexer_has_more:
            with _jobs_lock:
                _jobs[connection_id].update(running=False, total=source_total, copied=cached_total)
            return

        db.query(TimelineCacheRecord).filter_by(connection_id=connection_id).delete(synchronize_session=False)
        db.commit()

        while True:
            missing_ids = [row[0] for row in db.query(WazuhVulnerability.id)
                .outerjoin(TimelineCacheRecord, and_(
                    TimelineCacheRecord.connection_id == connection_id,
                    TimelineCacheRecord.vulnerability_id == WazuhVulnerability.id,
                ))
                .filter(WazuhVulnerability.connection_id == connection_id, TimelineCacheRecord.id.is_(None))
                .order_by(WazuhVulnerability.id).limit(BATCH_SIZE).all()]
            if not missing_ids:
                break
            rows = db.query(WazuhVulnerability).options(selectinload(WazuhVulnerability.history)) \
                .filter(WazuhVulnerability.id.in_(missing_ids)).order_by(WazuhVulnerability.id).all()
            db.add_all([
                TimelineCacheRecord(
                    connection_id=connection_id,
                    vulnerability_id=row.id,
                    agent_name=row.agent_name,
                    cve_id=row.cve_id,
                    status=row.status or "ACTIVE",
                    first_seen=row.first_seen,
                    payload=_record_payload(row),
                ) for row in rows
            ])
            db.commit()
            copied = db.query(TimelineCacheRecord.id).filter_by(connection_id=connection_id).count()
            with _jobs_lock:
                _jobs[connection_id].update(copied=copied)
        with _jobs_lock:
            _jobs[connection_id].update(running=False, copied=source_total)
    except Exception:
        db.rollback()
        with _jobs_lock:
            _jobs[connection_id] = {"running": False, "total": 0, "copied": 0, "error": "No se pudo preparar la caché de la línea de tiempo"}
    finally:
        db.close()


@router.post("/{connection_id}/refresh", status_code=202, responses={
    403: {"description": "Solo un administrador puede actualizar la caché"},
    404: {"description": CONNECTION_NOT_FOUND},
})
def refresh_cache(
    connection_id: int,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.role != "admin":
        raise HTTPException(status_code=403, detail="Solo un administrador puede actualizar la caché")
    if not db.query(WazuhConnection.id).filter_by(id=connection_id).first():
        raise HTTPException(status_code=404, detail=CONNECTION_NOT_FOUND)
    source_total = db.query(WazuhVulnerability.id).filter(WazuhVulnerability.connection_id == connection_id).count()
    cached_total = db.query(TimelineCacheRecord.id).filter_by(connection_id=connection_id).count()
    with _jobs_lock:
        existing_job = _jobs.get(connection_id)
        if existing_job and existing_job.get("running"):
            return {"status": "running", **existing_job}
        _jobs[connection_id] = {"running": True, "total": source_total, "copied": cached_total, "error": None}
    background_tasks.add_task(_copy_missing_records, connection_id)
    return {"status": "started", "total": source_total, "copied": cached_total}


@router.get("/{connection_id}/status")
def cache_status(
    connection_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    with _jobs_lock:
        job = dict(_jobs.get(connection_id, {}))
    if job:
        return {
            "running": bool(job.get("running")),
            "total": job.get("total", 0),
            "copied": job.get("copied", 0),
            "ready": not job.get("running") and job.get("copied", 0) >= job.get("total", 0),
            "error": job.get("error"),
        }
    source_total = db.query(WazuhVulnerability.id).filter(WazuhVulnerability.connection_id == connection_id).count()
    cached_total = db.query(TimelineCacheRecord.id).filter(TimelineCacheRecord.connection_id == connection_id).count()
    return {
        "running": bool(job.get("running")),
        "total": job.get("total", source_total),
        "copied": job.get("copied", cached_total),
        "ready": cached_total >= source_total,
        "error": job.get("error"),
    }


@router.get("/{connection_id}/records", responses={404: {"description": CONNECTION_NOT_FOUND}})
def get_cache_records(
    connection_id: int,
    skip: int = Query(0, ge=0),
    limit: int = Query(500, ge=1, le=500),
    group_ids: list[int] = Query(default=[]),
    severities: list[str] = Query(default=[]),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    connection = db.query(WazuhConnection).filter_by(id=connection_id).first()
    if not connection:
        raise HTTPException(status_code=404, detail=CONNECTION_NOT_FOUND)
    source_query = _scoped_source_query(db, connection_id, current_user)
    if source_query is None:
        return {"items": [], "total": 0, "skip": skip, "limit": limit, "source": "database", "sync_at": _iso(connection.last_sync_at)}
    source_query = _apply_selected_groups(source_query, db, connection_id, current_user, group_ids)
    if severities:
        source_query = source_query.filter(WazuhVulnerability.severity.in_(severities))
    total = source_query.count()
    cached_total = db.query(TimelineCacheRecord.id).filter_by(connection_id=connection_id).count()
    if cached_total >= db.query(WazuhVulnerability.id).filter_by(connection_id=connection_id).count() and cached_total:
        allowed_ids = source_query.with_entities(WazuhVulnerability.id)
        page = db.query(TimelineCacheRecord).filter(
            TimelineCacheRecord.connection_id == connection_id,
            TimelineCacheRecord.vulnerability_id.in_(allowed_ids),
        ).order_by(TimelineCacheRecord.id).offset(skip).limit(limit).all()
        items = [row.payload for row in page]
        source = "timeline_cache"
    else:
        page = source_query.options(selectinload(WazuhVulnerability.history)) \
            .order_by(WazuhVulnerability.id).offset(skip).limit(limit).all()
        items = [_record_payload(row) for row in page]
        source = "database"
    return {"items": items, "total": total, "skip": skip, "limit": limit, "source": source, "sync_at": _iso(connection.last_sync_at)}


@router.get("/{connection_id}/options", responses={404: {"description": CONNECTION_NOT_FOUND}})
def get_filter_options(
    connection_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not db.query(WazuhConnection.id).filter_by(id=connection_id).first():
        raise HTTPException(status_code=404, detail=CONNECTION_NOT_FOUND)
    query = _scoped_source_query(db, connection_id, current_user)
    if query is None:
        return {"agents": [], "vulnerabilities": [], "groups": [], "severities": []}
    agents = [row[0] for row in query.with_entities(WazuhVulnerability.agent_name).distinct().filter(WazuhVulnerability.agent_name.isnot(None)).order_by(WazuhVulnerability.agent_name).all()]
    cves = [row[0] for row in query.with_entities(WazuhVulnerability.cve_id).distinct().order_by(WazuhVulnerability.cve_id).all()]
    severities = [row[0] for row in query.with_entities(WazuhVulnerability.severity).distinct().filter(WazuhVulnerability.severity.isnot(None)).order_by(WazuhVulnerability.severity).all()]
    groups_query = db.query(WazuhGroup.id, WazuhGroup.group_name).filter(
        WazuhGroup.connection_id == connection_id,
        WazuhGroup.deleted.is_(False),
    )
    if current_user.role != "admin":
        groups_query = groups_query.join(UserGroups, UserGroups.group_id == WazuhGroup.id).filter(
            UserGroups.user_id == current_user.id
        )
    groups = [{"id": group_id, "name": name} for group_id, name in groups_query.order_by(WazuhGroup.group_name).distinct().all()]
    return {"agents": agents, "vulnerabilities": cves, "groups": groups, "severities": severities}
