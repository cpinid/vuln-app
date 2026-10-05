from app.db import Base
from sqlalchemy import (
    Column,
    Integer,
    Boolean,
    String,
    DateTime
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    is_active = Column(Boolean, default=False) 
    is_default_password = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    role = Column(String, default="user")  # Puede ser "admin" o "user"
    interactions = relationship("UserInteraction", back_populates="user")