# app/routers/users.py
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.db import get_db
from app.models.userModel import User
from app.schemas.user import NewUserRequest, UserResponse, ExistingUserRequest
from app.services.auth import get_current_user
from app.services import users as user_service
from app.core.exceptions import UserNotFoundError, UsernameAlreadyExistsError, InvalidToken, RoleCantDo, UserIsSame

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
    except InvalidToken as err:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(err)
        )

@router.post("/management/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(request: NewUserRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return user_service.create_user(request, db)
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

@router.get("/management/users", response_model=list[UserResponse])
def list_users(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return user_service.findUserByFilter("all", db, None)
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )
@router.delete("/management/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(user_id: int, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        user_service.deleteUser(user_id, db, current_user)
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

@router.put("/me", response_model=UserResponse, status_code=status.HTTP_202_ACCEPTED)
def update_user(request: ExistingUserRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return user_service.modifyUser(current_user.id, request, db, current_user)
    except RoleCantDo as err:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(err)
        )

@router.put("/management/users/{user_id}", response_model=UserResponse, status_code=status.HTTP_202_ACCEPTED)
def update_user_by_admin(user_id: int, request: ExistingUserRequest, current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    try:
        return user_service.modifyUser(user_id, request, db, current_user)
    except RoleCantDo as err:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(err)
        )
    except UserNotFoundError as err:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(err)
        )