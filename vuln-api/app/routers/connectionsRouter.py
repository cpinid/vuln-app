# app/routers/connections.py
import os
import requests
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from sqlalchemy.sql import func

from app.db import get_db
from app.models.userModel import User
from app.models.wazuhConnection import WazuhConnection
from app.models.savedTimelineView import SavedTimelineView
from app.schemas.wazuhSchema import WazuhConnectionRequest, WazuhConnectionResponse
from app.services import dbService
from app.services.authService import get_current_user
from app.services.cryptoService import encrypt, decrypt
from app.services.securityService import verify_domain
from app.services.dbService import guardar_conexion_db
from app.services.wazuhService import process_wazuh_vulnerabilities, fetch_all_vulns, test_connection, get_all_wazuh_connections_in_db, sync_agents_and_groups
from app.core.exceptions import NotFoundInDb, DomainNotFound, InvalidError, SSLError, ConnectionTimeoutError, \
    DatabaseError, RoleCantDo

router = APIRouter(prefix="/wazuh-connections", tags=["Connections"])

CONNECTION_NOT_FOUND = "Conexión no encontrada"#???? para que fue esto, que innecesario
DOMAINS_ALLOWLIST = [domain.strip().lower() for domain in os.getenv("DOMAINS_ALLOWLIST", "localhost").split(",") if domain.strip()]

#Lista las conexiones establecidas a wazuh guardadas en la base de datos
@router.get("", response_model=list[WazuhConnectionResponse], status_code=status.HTTP_200_OK,
            responses={status.HTTP_404_NOT_FOUND: {"description": "Error de base de datos"}})
def list_connections(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return get_all_wazuh_connections_in_db(db)
    except NotFoundInDb as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )

 #Crea la conexion con el servidor de wazuh, para ello verifica:
 # 1- Si existe ya la conexion con el mismo nombre
 # 2- Testea si se puede establecer la conexion con el servidor de wazuh
 # 3 - Guarda las credenciales y datos del servidor wazuh en la base de datos   
@router.post("", status_code=status.HTTP_201_CREATED,
             responses={status.HTTP_400_BAD_REQUEST: {"description": "Ya existe una conexión con ese nombre o problema de conexión con Wazuh"},
                        status.HTTP_408_REQUEST_TIMEOUT: {"description": "Problema de conexión con indexer"},
                        status.HTTP_500_INTERNAL_SERVER_ERROR: {"description": "Error de base de datos"}})
def create_connection(request: WazuhConnectionRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    # Autorizar antes de probar la URL para impedir llamadas salientes desde usuarios no administradores.
    if current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede crear una conexión de Wazuh")

    if db.query(WazuhConnection).filter(WazuhConnection.name == request.name).first():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Ya existe una conexión con ese nombre")

    # Validar el Manager antes de guardar la conexión; test_connection valida el Indexer.
    try:
        verify_domain(request.server_url, DOMAINS_ALLOWLIST)
    except (DomainNotFound, ValueError) as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="URL del Wazuh Manager inválida o no permitida") from err
    
    try:
        ok = test_connection(request.indexer_url, request.indexer_user, request.indexer_password)
    except(InvalidError, SSLError, ConnectionError, DomainNotFound, ValueError) as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )
    except ConnectionTimeoutError as err:
        raise HTTPException(
            status_code=status.HTTP_408_REQUEST_TIMEOUT,
            detail=str(err)
        )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No se pudo autenticar con el servidor Wazuh (credenciales o permisos inválidos)"
        )
    try:
        wazuh_id = guardar_conexion_db(request, current_user, db)
    except DatabaseError as err:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=str(err)
        )
    return {"message": "Conexión creada", "id": wazuh_id}

#Revisar
@router.put("/{conn_id}",
            responses={status.HTTP_404_NOT_FOUND: {"description": "Conexión no encontrada"},
                        status.HTTP_400_BAD_REQUEST: {"description": "El dominio del indexador no está en la lista de permitidos"}})
def update_connection(
    conn_id: int,
    request: WazuhConnectionRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede modificar una conexión de Wazuh")

    conn = db.query(WazuhConnection).filter(WazuhConnection.id == conn_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=CONNECTION_NOT_FOUND)

    # Revalidar ambos destinos al modificarlos, antes de persistir nuevas URLs.
    try:
        verify_domain(request.indexer_url, DOMAINS_ALLOWLIST)
        verify_domain(request.server_url, DOMAINS_ALLOWLIST)
    except (DomainNotFound, ValueError) as err:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="URL de Wazuh inválida o no permitida") from err

    conn.name = request.name
    conn.indexer_url = request.indexer_url
    conn.indexer_user = request.indexer_user
    if request.indexer_password:
        conn.indexer_password = encrypt(request.indexer_password)
    conn.server_url = request.server_url
    conn.server_user = request.server_user
    if request.server_password:
        conn.server_password = encrypt(request.server_password)
    db.commit()
    return {"message": "Conexión actualizada"}

#REvisar
@router.delete("/{conn_id}",
            responses={status.HTTP_404_NOT_FOUND: {"description": "Conexión no encontrada"}})
def delete_connection(
    conn_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return dbService.delete_connection(conn_id, current_user, db)

@router.post("/{conn_id}/test",
            responses={status.HTTP_404_NOT_FOUND: {"description": "Conexión no encontrada"}})
def test_wazuh_connection(
    conn_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede probar una conexión de Wazuh")

    conn = db.query(WazuhConnection).filter(WazuhConnection.id == conn_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=CONNECTION_NOT_FOUND)

    ok = test_connection(conn.indexer_url, conn.indexer_user, decrypt(conn.indexer_password))

    conn.tested = True
    conn.last_tested_at = func.now()
    conn.last_test_ok = ok
    db.commit()

    return {"ok": ok, "message": "Conexión exitosa" if ok else "No se pudo conectar"}

#Revisar
@router.post("/{conn_id}/sync",
            responses={status.HTTP_404_NOT_FOUND: {"description": "Conexión no encontrada"},
                       status.HTTP_400_BAD_REQUEST: {"description": "La conexión está inactiva"},
                       status.HTTP_502_BAD_GATEWAY: {"description": "No se pudo sincronizar con Wazuh"}})
def sync_connection(
    conn_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede sincronizar una conexión de Wazuh")

    conn = db.query(WazuhConnection).filter(WazuhConnection.id == conn_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=CONNECTION_NOT_FOUND)
    if not conn.is_active:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="La conexión está inactiva")

    try:
        # Usar la conexión elegida en la URL: sus credenciales del Server sirven
        # para los grupos/agentes y las del Indexer para las vulnerabilidades.
        group_count, agent_count = sync_agents_and_groups(db, conn)
        raw_vulns = fetch_all_vulns(conn.indexer_url, conn.indexer_user, decrypt(conn.indexer_password))
        count = process_wazuh_vulnerabilities(db, conn.id, raw_vulns)
        db.query(SavedTimelineView).filter_by(connection_id=conn.id).delete(synchronize_session=False)
        # Confirmar todo junto; los servicios anteriores solo hicieron flush.
        db.commit()
    except (requests.exceptions.RequestException, InvalidError) as exc:
        # Deshacer también los grupos y agentes si alguna consulta falla:
        # la conexión no debe quedar sincronizada a medias.
        db.rollback()
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail="No se pudo sincronizar la conexión con Wazuh") from exc
    except Exception:
        db.rollback()
        raise

    # Son cantidades procesadas; incluyen tanto altas como actualizaciones.
    return {"synced": count, "connection": conn.name, "groups": group_count, "agents": agent_count}
