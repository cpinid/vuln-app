from sqlalchemy.orm import Session
from sqlalchemy.sql import func


from app.models.wazuhConnection import WazuhConnection
from app.schemas.wazuhSchema import WazuhConnectionRequest 

from app.services.cryptoService import encrypt

from app.core.exceptions import DatabaseError

#Guarda las tuplas de conexiones de wazuh en la base de datos
#Intenta hacer commit, pero si ocurre algun error hace rollback
def guardarConexionDB(request: WazuhConnectionRequest, db: Session):
    conn = WazuhConnection(
        name=request.name,
        indexer_url=request.indexer_url,
        wazuh_user=request.wazuh_user,
        wazuh_password=encrypt(request.wazuh_password),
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
        raise DatabaseError(f"No se pudo establecer una conexion con la base de datos")
