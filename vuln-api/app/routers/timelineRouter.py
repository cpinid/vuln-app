from datetime import datetime, timedelta, timezone
import gzip
import io
import json

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.savedTimelineView import SavedTimelineView
from app.models.userModel import User
from app.models.wazuhConnection import WazuhConnection
from app.services.authService import get_current_user

router = APIRouter(prefix="/timeline/views", tags=["Timeline views"])


MAX_DECOMPRESSED_VIEW_BYTES = 256 * 1024 * 1024


@router.get("/{connection_id}/{filter_key}")
def get_saved_view(
    connection_id: int,
    filter_key: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not db.query(WazuhConnection.id).filter(WazuhConnection.id == connection_id).first():
        raise HTTPException(status_code=404, detail="Conexión no encontrada")
    saved = db.query(SavedTimelineView).filter_by(
        connection_id=connection_id, filter_key=filter_key
    ).first()
    if not saved:
        raise HTTPException(status_code=404, detail="Vista no guardada")
    updated_at = saved.updated_at
    if updated_at and updated_at.tzinfo is None:
        updated_at = updated_at.replace(tzinfo=timezone.utc)
    if updated_at and updated_at < datetime.now(timezone.utc) - timedelta(hours=1):
        raise HTTPException(status_code=404, detail="Vista expirada")
    return {"payload": saved.payload}


@router.put("/{connection_id}/{filter_key}", status_code=204)
async def save_view(
    connection_id: int,
    filter_key: str,
    request: Request,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    raw_body = await request.body()
    if len(raw_body) > MAX_DECOMPRESSED_VIEW_BYTES:
        raise HTTPException(status_code=413, detail="La vista supera el tamaño permitido")
    try:
        if request.headers.get("content-encoding", "").lower() == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(raw_body)) as compressed:
                decoded_body = compressed.read(MAX_DECOMPRESSED_VIEW_BYTES + 1)
        else:
            decoded_body = raw_body
        if len(decoded_body) > MAX_DECOMPRESSED_VIEW_BYTES:
            raise HTTPException(status_code=413, detail="La vista supera el tamaño permitido")
        document = json.loads(decoded_body)
        payload = document.get("payload")
        if not isinstance(payload, dict):
            raise ValueError("payload debe ser un objeto")
    except (OSError, EOFError, json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="El contenido de la vista guardada es inválido") from exc
    if not db.query(WazuhConnection.id).filter(WazuhConnection.id == connection_id).first():
        raise HTTPException(status_code=404, detail="Conexión no encontrada")
    saved = db.query(SavedTimelineView).filter_by(
        connection_id=connection_id, filter_key=filter_key
    ).first()
    if saved:
        saved.payload = payload
        saved.updated_at = datetime.now(timezone.utc)
    else:
        db.add(SavedTimelineView(
            connection_id=connection_id,
            filter_key=filter_key,
            payload=payload,
        ))
    db.commit()
