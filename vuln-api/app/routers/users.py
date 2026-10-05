# app/routers/users.py
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.db import get_db
from app.models.userModel import User
from app.schemas.user import NewUserRequest, UserResponse, ExistingUserRequest
from app.services.auth import get_current_user, verificarRol
from app.services import users as user_service

router = APIRouter(prefix="/users", tags=["Users"])

@router.get("/me", response_model=UserResponse)
def get_user_me(current_user: User = Depends(get_current_user)):
    return current_user

@router.post("/gestion/crearUsuario")
def create_user(request: NewUserRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verificarRol(current_user, "admin"):
        raise HTTPException(status_code=403, detail="No tienes permisos para crear usuarios")
    else:
        return user_service.create_user(request, db)

@router.get("/gestion/listarUsuarios", response_model=list[UserResponse])
def list_users(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    users = user_service.findUserByFilter("all", db, None)
    if not users:
        raise HTTPException(status_code=404, detail="No se encontraron usuarios")
    return users

@router.delete("/gestion/eliminarUsuario/{user_id}")
def delete_user(user_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.id == user_id:
        raise HTTPException(status_code=400, detail="No puedes eliminarte a ti mismo")
    if not verificarRol(current_user, "admin"):
        raise HTTPException(status_code=403, detail="No tienes permisos para eliminar usuarios")
    if not user_service.findUserByFilter("id", db, user_id):
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    else:
        return user_service.deleteUser(user_id, db)

@router.put("/gestion/actualizarMiUsuario/{user_id}")
def update_user(user_id: int, request: ExistingUserRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.id == user_id:
        return user_service.modifyUser(user_id, request, db)
    else:
        raise HTTPException(status_code=403, detail="No tienes permisos para actualizar este usuario")

@router.put("/gestion/actualizarUsuarioAdmin/{user_id}")
def update_user_by_admin(user_id: int, request: ExistingUserRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if not verificarRol(current_user, "admin"):
        raise HTTPException(status_code=403, detail="No tienes permisos para actualizar usuarios")
    if not user_service.findUserByFilter("id", db, user_id):
        raise HTTPException(status_code=404, detail="Usuario no encontrado")
    else:
        return user_service.modifyUser(user_id, request, db)