from sqlalchemy import (
    Column,
    Integer,
    String,
    Boolean, UniqueConstraint
)

from app.db import Base
from sqlalchemy.orm import relationship


class WazuhGroup(Base):
    __tablename__ = "groups"
    # Este ID local identifica al grupo y es referenciado por agent_groups.group_id.
    id = Column(Integer, primary_key=True, unique=True, index=True, autoincrement=True)
    # El mismo nombre de grupo puede existir en conexiones distintas.
    connection_id = Column(Integer, nullable=False)
    group_name = Column(String, index=True, nullable=False)
    agent_count = Column(Integer, nullable=False)
    # Baja lógica: conserva el registro si Wazuh deja de devolver ese grupo.
    deleted = Column(Boolean, nullable=False, default=False)
    # Lado inverso de WazuhAgent.groups: permite consultar grupo.agents.
    agents = relationship("WazuhAgent", secondary="agent_groups", back_populates="groups")


class RawWazuhGroup:
    name: str
    count: int

    def __init__(self, data: dict):
        self.name = data['name']
        self.count = data['count']
