from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.exceptions import RoleCantDo
from app.db import get_db
from app.models import User
from app.schemas.groupSchema import GroupResponse
from app.services import groupService
from app.services.authService import get_current_user

router = APIRouter(prefix="/groups", tags=["Groups"])

@router.get("/", response_model=dict[int, GroupResponse])
def list_users_groups(current_user: Annotated[User, Depends(get_current_user)], db: Annotated[Session, Depends(get_db)]):
    if current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede ver la lista de grupos")

    return groupService.get_all_groups(db)