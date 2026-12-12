from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.savedTimelineView import SavedTimelineView
from app.models.userModel import User
from app.models.wazuhConnection import WazuhConnection
from app.services.authService import get_current_user

router = APIRouter(prefix="/timeline/views", tags=["Timeline views"])


class TimelineViewPayload(BaseModel):
    payload: dict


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
def save_view(
    connection_id: int,
    filter_key: str,
    body: TimelineViewPayload,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if not db.query(WazuhConnection.id).filter(WazuhConnection.id == connection_id).first():
        raise HTTPException(status_code=404, detail="Conexión no encontrada")
    saved = db.query(SavedTimelineView).filter_by(
        connection_id=connection_id, filter_key=filter_key
    ).first()
    if saved:
        saved.payload = body.payload
        saved.updated_at = datetime.now(timezone.utc)
    else:
        db.add(SavedTimelineView(
            connection_id=connection_id,
            filter_key=filter_key,
            payload=body.payload,
        ))
    db.commit()
