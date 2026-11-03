# app/services/users.py
import os

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import jwt
from pydantic import  ValidationError
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.userModel import User
from app.services import groupService
from app.services.cryptoService import hash_password, verify_password
from app.schemas.userSchema import NewUserRequest, ModifySelfRequest, ModifyUserRequest
from app.schemas.tokenSchema import TokenPayload
from app.core.exceptions import UserNotFoundError, UsernameAlreadyExistsError, InvalidPasswordError, InvalidToken, RoleCantDo, UserIsSame


SECRET_KEY = os.getenv("SECRET_KEY", "dev-secret-key")
ALGORITHM = "HS256"



#Variable global para definir la ruta de login para el esquema de autenticacion OAuth2
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

#Obtiene el usuario actual que este usando la app, para verificar que sea el quien ahce cambios, etc
def get_current_user(db: Session, token: str = Depends(oauth2_scheme)):
    try:
        #Se valida que el payload tenga la estructura correcta y que el token sea valido
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        token_data = TokenPayload.model_validate(payload)
    except(jwt.PyJWTError, ValidationError):
        raise InvalidToken("Token invalido o expirado")
    user = db.query(User).filter(User.id == int(token_data.sub)).first()
    if not user:
        raise UserNotFoundError("Usuario no encontrado")
    else:
        return user

#Crea un usuario nuevo verificando que no exista alguien del mismo nombre
def create_user(request: NewUserRequest, db: Session, current_user: User):
    if current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede crear usuarios")

    if not verify_user_name(request.username, db):
        new_user = User(
            username=request.username, 
            password_hash=hash_password(request.password),
            role = request.role,
            is_default_password=True,
        )
        db.add(new_user)
        db.flush()
        
        if request.groups:
            groupService.set_user_groups(new_user.id, request.groups, db)


        db.commit()
        db.refresh(new_user)
        return new_user
    else:
        raise UsernameAlreadyExistsError("Nombre de usuario ya existe, crea uno con otro nombre")
    
#Permite borrar un usuario existente, esto deberia ser solo para administrador, creo que esta en el endpoint
def delete_user(user_id: int, db: Session, current_user: User):
    if current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede eliminar usuarios")

    if(user_id == current_user.id):
        raise UserIsSame("No puedes eliminarte a ti mismo!")
    user = find_user_by_filter("id", db, user_id)
    if not user:
        raise UserNotFoundError(f"Usuario con id {user_id} no encontrado")
    db.delete(user)
    db.commit()
    return {"message": "Usuario eliminado"}

# Permite al usuario modificar su propio nombre y contraseña
def modify_self_user(request: ModifySelfRequest, db: Session, current_user: User):
    if current_user.role == "admin" and current_user.id != current_user.id:
        raise RoleCantDo("No tienes permisos para modificar este usuario")
    if request.role is not None and current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede modificar roles")
    
    user_id = current_user.id
    user = find_user_by_filter("id", db, user_id)

    if not user:
        raise UserNotFoundError(f"Usuario con id {user_id} no encontrado")

    if request.password:
        if verify_password(request.password, user.password_hash):
            raise InvalidPasswordError("La nueva contraseña debe ser distinta a la anterior")
        user.password_hash = hash_password(request.password)

    db.commit()
    db.refresh(user)
    return user

#Permite modificar al usuario su nombre y/o contrasena, verifica que no sean vacias ni que sean la misma que la anterior
def modify_user(user_id: int, request: ModifyUserRequest, db: Session, current_user: User):
    if current_user.role != "admin" and current_user.id != user_id:
        raise RoleCantDo("No tienes permisos para modificar este usuario")
    
    if request.role is not None and current_user.role != "admin":
        raise RoleCantDo("Solo un administrador puede modificar roles")
    
    user = find_user_by_filter("id", db, user_id)

    if not user:
        raise UserNotFoundError(f"Usuario con id {user_id} no encontrado")
    
    if(request.username):
        if verify_user_name(request.username, db, user_id):
            raise UsernameAlreadyExistsError("Ya existe un usuario con ese nombre")
        user.username = request.username

    if(request.role and current_user.role == "admin"):
         user.role = request.role
    db.commit()

    if len(request.groups) > 0:
        groupService.set_user_groups(user.id, request.groups, db)

    db.refresh(user)
    return user

#Funcion creada para buscar usuarios por filtros, por el momento, tenemos que busque a todos, por username o por id
def find_user_by_filter(filter_type: str, db: Session, filter_value: str = None):
    if filter_type == "all":
        return get_all_users(db)
        
    elif filter_type == "username":
        return db.query(User).filter(User.username == filter_value).first()
    
    elif filter_type == "id":
        if filter_value is None or not str(filter_value).isdigit():
            return None     
        return db.query(User).filter(User.id == int(filter_value)).first()
    
    return None

#Verifica si el nombre ingresado ya pertenece a algun usuario de la base de datos, true si existe, false si no
def verify_user_name(username: str, db: Session, exclude_user: int = None):
    existing = find_user_by_filter("username", db, username)
    if not existing:
        return False
    
    if exclude_user is not None and existing.id == exclude_user:
        return False
    
    return True

#Obtiene todos los usuarios
def get_all_users(db: Session = Depends(get_db)):
    users = db.query(User).all()
    return users



