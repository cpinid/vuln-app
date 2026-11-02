from app.db import Base
from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    ForeignKey
    )
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

class Agent(Base):
    __tablename__ = "agents"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String, index=True)
    groups = relationship("WazuhGroup", secondary="agent_groups", back_populates="agents")