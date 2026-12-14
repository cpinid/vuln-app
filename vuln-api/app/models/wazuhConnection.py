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

class WazuhConnection(Base):
    __tablename__ = "wazuh_connections"
    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    name = Column(String, nullable=False, unique=True)
    indexer_url = Column(String, nullable=False)
    indexer_user = Column(String, nullable=False)
    indexer_password = Column(String, nullable=False)
    server_url = Column(String, nullable=False)
    server_user = Column(String, nullable=False)
    server_password = Column(String, nullable=False)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    vulnerabilities = relationship("WazuhVulnerability", back_populates="connection", cascade="all, delete-orphan")
    # Cada agente pertenece a una conexión. Al eliminar la conexión mediante
    # el ORM, también se eliminan sus agentes y las asociaciones de estos con grupos.
    agents = relationship("WazuhAgent", back_populates="connection", cascade="all, delete-orphan")
    tested = Column(Boolean, default=False)
    last_tested_at = Column(DateTime(timezone=True), nullable=True)
    last_test_ok = Column(Boolean, nullable=True)
    last_sync_at = Column(DateTime(timezone=True), nullable=True)
