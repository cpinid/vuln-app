# app/routers/auth.py
from typing import Annotated
from fastapi import APIRouter, Depends, HTTPException, Request, status # <-- Importar Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from app.db import get_db
from app.models.userModel import User
from app.schemas.user import ChangePasswordRequest
from app.services.security import validate_strong_password
from app.services import auth as auth_service
from app.services.crypto import verify_password
from app.limiter import limiter # <-- Importar el limitador
from app.schemas.token import TokenResponse, TokenPayload
from app.core.exceptions import InvalidToken, InvalidPasswordError, InvalidNewPassword
router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute") 
def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)) -> TokenResponse:
    try:
        user = auth_service.authenticate_user(db, form_data.username, form_data.password)
        payload = TokenPayload(sub=str(user.id), role=user.role)
        tokenResponse = auth_service.create_access_token(payload)
        return tokenResponse
    except InvalidToken as err:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(err)
        )
    except InvalidPasswordError as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )

@router.post("/change-password")
def change_password(request: ChangePasswordRequest, current_user: Annotated[User, Depends(auth_service.get_current_user)], db: Session = Depends(get_db)):
    if(request.old_password == request.new_password):
        raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(f"No puede ser la misma contrasenia!")
                )
    if(request.new_password != request.confirm_password):
        raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=(f"Las contrasenias no coinciden!")
                )
    try:
        verify_password(request.old_password, current_user.password_hash)
        validate_strong_password(request.new_password)

    except (InvalidNewPassword, InvalidPasswordError) as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )
    auth_service.firstLogin(request.new_password, current_user, db)
    return {"message": "Contraseña actualizada exitosamente"}