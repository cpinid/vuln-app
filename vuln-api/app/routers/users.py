# app/routers/users.py
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.db import get_db
from app.models.userModel import User
from app.schemas.user import NewUserRequest, UserResponse, ExistingUserRequest
from app.services.auth import get_current_user, verificarRol
from app.services import users as user_service
from app.core.exceptions import UserNotFoundError, UsernameAlreadyExistsError, InvalidPasswordError, InvalidToken, RoleCantDo, UserIsSame

router = APIRouter(prefix="/users", tags=["Users"])

@router.get("/me", response_model=UserResponse)
def get_user_me(current_user: User = Depends(get_current_user)):
    try:
        return current_user
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )

@router.post("/management/createUser")
def create_user(request: NewUserRequest, current_user: User = Depends(get_current_user), db: Session = Dependse(get_db)):
    try:
        return user_service.create_user(request, db)
    except (UsernameAlreadyExistsError, RoleCantDo) as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )

@router.get("/management/listUsers", response_model=list[UserResponse])
def list_users(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return user_service.findUserByFilter("all", db, None)
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )
@router.delete("/management/deleteUser/{user_id}")
def delete_user(user_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        user_service.deleteUser(user_id, db)
    except (RoleCantDo, UserIsSame) as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )

@router.put("/management/updateMyUser/{user_id}")
def update_user(user_id: int, request: ExistingUserRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return user_service.modifyUser(user_id, request, db)
    except 
    if current_user.id == user_id:
        return user_service.modifyUser(user_id, request, db)
    else:
        raise HTTPException(status_code=403, detail="No tienes permisos para actualizar este usuario")

@router.put("/management/UpdateUserAdmin/{user_id}")
def update_user_by_admin(user_id: int, request: ExistingUserRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verificarRol(current_user, "admin"):
        raise HTTPException(status_code=403, detail="No tienes permisos para actualizar usuarios")
    if not user_service.findUserByFilter("id", db, user_id):
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    else:
        return user_service.modifyUser(user_id, request, db)