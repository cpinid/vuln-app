import re
from datetime import datetime, timezone
from fastapi import HTTPException
from sqlalchemy.orm import Session
from app.models import WazuhVulnerability, VulnerabilityHistory

def validate_strong_password(password: str) -> None:
    errors = []
    if len(password) < 8:
        errors.append("mínimo 8 caracteres")
    if not re.search(r"[A-Z]", password):
        errors.append("al menos una letra mayúscula")
    if not re.search(r"[a-z]", password):
        errors.append("al menos una letra minúscula")
    if not re.search(r"\d", password):
        errors.append("al menos un número")
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-]", password):
        errors.append("al menos un carácter especial (!@#$%^&*...)")
    if errors:
        raise HTTPException(
            status_code=400,
            detail=f"La contraseña no es suficientemente robusta: {', '.join(errors)}",
        )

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
        chunk = missing_list[i:i+5000]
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

def process_wazuh_vulnerabilities(db: Session, conn_id: int, vuln_batches) -> int:
    count = 0
    seen_vuln_ids = set()
    now = datetime.now(timezone.utc)

    # 1. Diccionario en memoria
    active_vulns_in_db = db.query(WazuhVulnerability).filter_by(connection_id=conn_id, status="ACTIVE").all()
    db_vuln_lookup = { (v.agent_id, v.cve_id, v.package_name, v.package_version): v for v in active_vulns_in_db }
    active_vuln_dict = {v.id: v for v in active_vulns_in_db}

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
                VulnerabilityHistory(vulnerability_id=nv.id, action="DETECTED", details="Vulnerabilidad identificada por primera vez")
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
            VulnerabilityHistory(vulnerability_id=nv.id, action="DETECTED", details="Vulnerabilidad identificada por primera vez")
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
            chunk = seen_list[i:i+BATCH_SIZE]
            db.query(WazuhVulnerability).filter(WazuhVulnerability.id.in_(chunk)).update(
                {"last_seen": now}, synchronize_session=False
            )

    _resolve_missing_vulns(db, active_vuln_dict, seen_vuln_ids)
    return count