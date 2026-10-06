# app/routers/auth.py
from typing import Annotated
from fastapi import APIRouter, Depends, HTTPException, Request, status # <-- Importar Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.userModel import User
from app.schemas.userSchema import ChangePasswordRequest
from app.schemas.tokenSchema import TokenResponse, TokenPayload
from app.schemas.userSchema import UserResponse
from app.services.securityService import validate_strong_password
from app.services.cryptoService import verify_password
from app.services.authService import authenticate_user, create_access_token, firstLogin, get_current_user
from app.limiter import limiter # <-- Importar el limitador
from app.core.exceptions import InvalidToken, InvalidPasswordError, InvalidNewPassword, InvalidError

router = APIRouter(prefix="/auth", tags=["Auth"])


@router.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute") 
#Login comun y corriente, genera el jwt usado para recoger la id del usuario
def login(request: Request, form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)) -> TokenResponse:
    try:
        user = authenticate_user(db, form_data.username, form_data.password)
        payload = TokenPayload(sub=str(user.id), role=user.role)
        tokenResponse = create_access_token(payload)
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

#Se llega a este post solo 1 vez, para cambiar la contrasenia cuando el usuario tiene la cuenta inactiva y es su primera vez logeandose
@router.post("/change-password", response_model=UserResponse)
def change_password(request: ChangePasswordRequest, current_user: Annotated[User, Depends(get_current_user)], db: Session = Depends(get_db)):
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
    try:
        return firstLogin(request.new_password, current_user, db)
    except InvalidError as err:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(err)
        )