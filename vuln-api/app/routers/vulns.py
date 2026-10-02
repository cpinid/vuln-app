# app/routers/vulns.py
from typing import Optional
from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session
from sqlalchemy import func
from app.db import get_db
from app.models import User, WazuhConnection, WazuhVulnerability
from app.services.auth import get_current_user
from app.crypto import decrypt
from app.wazuh_client import fetch_all_vulns
from app.services.wazuh import process_wazuh_vulnerabilities

router = APIRouter(prefix="/vulns", tags=["Vulnerabilities"])

@router.post("/sync-all")
def sync_all_connections(db: Session = Depends(get_db), current_user: User = Depends(get_current_user)):
    conns = db.query(WazuhConnection).filter(WazuhConnection.is_active == True).all()
    results = []

    for conn in conns:
        try:
            raw_vulns = fetch_all_vulns(
                conn.indexer_url,
                conn.wazuh_user,
                decrypt(conn.wazuh_password),
            )

            count = process_wazuh_vulnerabilities(db, conn.id, raw_vulns)
            db.commit()
            results.append({"connection": conn.name, "synced": count, "ok": True})
        except Exception as e:
            db.rollback()
            results.append({"connection": conn.name, "ok": False, "error": str(e)})

    return results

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
    include_history: bool = Query(False, description="Incluir el historial completo de la vulnerabilidad"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(
        WazuhVulnerability,
        (func.extract('epoch', WazuhVulnerability.last_seen - WazuhVulnerability.first_seen) / 86400.0).label("dwell_time_days"),
        (func.extract('epoch', func.now() - WazuhVulnerability.first_seen) / 86400.0).label("total_age_days")
    )
    
    # Aplicar filtros de búsqueda
    if connection_id:
        query = query.filter(WazuhVulnerability.connection_id == connection_id)
    if severity:
        query = query.filter(WazuhVulnerability.severity == severity)
    if status:
        query = query.filter(WazuhVulnerability.status == status)
    if cve_id:
        query = query.filter(WazuhVulnerability.cve_id.ilike(f"%{cve_id}%"))
    if agent_name:
        query = query.filter(WazuhVulnerability.agent_name.ilike(f"%{agent_name}%"))

    # Calcular el total de elementos antes de paginar para informar al frontend
    total_count = query.count()
    response.headers["X-Total-Count"] = str(total_count)
    response.headers["Access-Control-Expose-Headers"] = "X-Total-Count"

    # Aplicar paginación a nivel de base de datos
    results = query.offset(skip).limit(limit).all()
    
    return [
        {
            "id": v.id,
            "connection_id": v.connection_id,
            "connection_name": v.connection.name if v.connection else None,
            "status": v.status,
            "agent_id": v.agent_id,
            "agent_name": v.agent_name,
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