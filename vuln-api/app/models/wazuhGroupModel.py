from sqlalchemy import (
    Column,
    Integer,
    String,
    ForeignKey, Boolean
)

from app.db import Base


class WazuhGroup(Base):
    __tablename__ = "groups"
    id = Column(Integer, primary_key=True, unique=True, index=True, autoincrement=True)
    connection_id = Column(Integer, primary_key=True, nullable=False)
    group_name = Column(String, primary_key=True, index=True, nullable=False)
    agent_count = Column(Integer, nullable=False)
    deleted = Column(Boolean, nullable=False, default=False)


class RawWazuhGroup:
    name: str
    count: int

    def __init__(self, data: dict):
        self.name = data['name']
        self.count = data['count']
