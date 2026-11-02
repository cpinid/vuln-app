from fastapi import HTTPException
from sqlalchemy.orm import Session
from sqlalchemy.sql import func
from starlette import status

from app.models import User
from app.models.wazuhConnection import WazuhConnection
from app.models.wazuhGroupModel import WazuhGroup
from app.schemas.wazuhSchema import WazuhConnectionRequest

from app.services.cryptoService import encrypt

from app.core.exceptions import DatabaseError, RoleCantDo


#Guarda las tuplas de conexiones de wazuh en la base de datos
#Intenta hacer commit, pero si ocurre algun error hace rollback
def guardar_conexion_db(request: WazuhConnectionRequest, current_user: User, db: Session):
    if current_user.role != "admin":
        raise RoleCantDo(f"Solo un administrador puede crear una conexión de Wazuh")

    conn = WazuhConnection(
        name=request.name,
        indexer_url=request.indexer_url,
        indexer_user=request.indexer_user,
        indexer_password=encrypt(request.indexer_password),
        server_url=request.server_url,
        server_user=request.server_user,
        server_password=encrypt(request.server_password),
        tested=True,
        last_tested_at=func.now(),
        last_test_ok=True,
    )
    try: 
        db.add(conn)
        db.commit()
        db.refresh(conn)
        return conn.id
    except Exception:
        db.rollback()
        raise DatabaseError("No se pudo establecer una conexion con la base de datos")

def delete_connection(conn_id: int, current_user: User, db: Session):
    if current_user.role != "admin":
        raise RoleCantDo(f"Solo un administrador puede eliminar una conexión de Wazuh")

    conn = db.query(WazuhConnection).filter(WazuhConnection.id == conn_id).first()
    if not conn:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Conexión no encontrada")
    db.delete(conn)
    db.commit()

    groups = db.query(WazuhGroup).filter_by(connection_id=conn_id).all()
    for group in groups:
        group.deleted = True
        db.add(group)
    db.commit()
    return {"message": "Conexión eliminada"}