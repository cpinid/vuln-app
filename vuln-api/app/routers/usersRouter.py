# app/routers/users.py

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.userModel import User
from app.schemas.userSchema import NewUserRequest, UserResponse, ModifySelfRequest, ModifyUserRequest
from app.services.authService import get_current_user
from app.services import usersService, groupService
from app.core.exceptions import UserNotFoundError, UsernameAlreadyExistsError, InvalidToken, RoleCantDo, UserIsSame, InvalidPasswordError

router = APIRouter(prefix="/users", tags=["Users"])

@router.get("/me", response_model=UserResponse,
            responses={status.HTTP_404_NOT_FOUND: {"description": "Usuario no encontrado"},
                       status.HTTP_401_UNAUTHORIZED: {"description": "Token inválido"}})
#Obtiene el usuario que esta usando la plataforma gracias al jwt
def get_user_me(current_user: User = Depends(get_current_user)):
    try:
        return current_user
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )
    except InvalidToken as err:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(err)
        )
#Un [Rol] crea un usuario que estara inactivo hasta que inicie sesion, puede elegir el rol nombre y pass momentanea
@router.post("/management/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED,
             responses={status.HTTP_400_BAD_REQUEST: {"description": "El nombre de usuario ya existe"},
                        status.HTTP_403_FORBIDDEN: {"description": "Solo un administrador puede crear usuarios"}})
def create_user(request: NewUserRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return usersService.create_user(request, db, current_user)
    except UsernameAlreadyExistsError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )
    except RoleCantDo as err:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(err)
        )
#Obtiene la lista completa de usuarios existentes
@router.get("/management/users", response_model=list[UserResponse],
            responses={status.HTTP_404_NOT_FOUND: {"description": "No hay usuarios registrados"}})
def list_users(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return usersService.find_user_by_filter("all", db)
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )

@router.get("/management/users_groups", response_model=dict[int, list[int]],
            responses={status.HTTP_404_NOT_FOUND: {"description": "No hay usuarios registrados"}})
def list_users_groups(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede ver los grupos de los usuarios")

    try:
        return groupService.get_all_users_groups(db)
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )

#Se borra a un usuario, solo [Rol] puede borrar usuarios (se espera que admin)
@router.delete("/management/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT,
               responses={status.HTTP_400_BAD_REQUEST: {"description": "No puedes eliminarte a ti mismo"},
                          status.HTTP_404_NOT_FOUND: {"description": "Usuario no encontrado"},
                          status.HTTP_403_FORBIDDEN: {"description": "Solo un administrador puede eliminar usuarios"}})
def delete_user(user_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        usersService.delete_user(user_id, db, current_user)
    except UserIsSame as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )
    except RoleCantDo as err:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(err)
        )
#Modifica el usuario de un... usuario, o sea, a el mismo
@router.put("/me", response_model=UserResponse, status_code=status.HTTP_202_ACCEPTED,
            responses={status.HTTP_403_FORBIDDEN: {"description": "No tienes permisos para modificar este usuario"},
                       status.HTTP_400_BAD_REQUEST: {"description": "Contraseña inválida o nombre de usuario ya existente"},
                       status.HTTP_404_NOT_FOUND: {"description": "Usuario no encontrado"}})
def update_user(request: ModifySelfRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return usersService.modify_self_user(request, db, current_user)
    except RoleCantDo as err:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(err)
        )
    except InvalidPasswordError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )
    except UsernameAlreadyExistsError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )
#Modifica un usuario por un [Rol], este puede modificar cosas de otro usuario mientras no se borre a el mismo
@router.put("/management/users/{user_id}", response_model=UserResponse, status_code=status.HTTP_202_ACCEPTED,
            responses={status.HTTP_400_BAD_REQUEST: {"description": "Sin permisos, contraseña inválida o nombre ya existente"},
                       status.HTTP_404_NOT_FOUND: {"description": "Usuario no encontrado"}})
def update_user_by_admin(user_id: int, request: ModifyUserRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return usersService.modify_user(user_id, request, db, current_user)
    except RoleCantDo as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )
    except InvalidPasswordError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )
    except UsernameAlreadyExistsError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )