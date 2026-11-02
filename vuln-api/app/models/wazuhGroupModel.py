from sqlalchemy import (
    Column,
    Integer,
    String,
    Boolean, UniqueConstraint
)

from app.db import Base


class WazuhGroup(Base):
    __tablename__ = "groups"
    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    connection_id = Column(Integer, nullable=False)
    group_name = Column(String, index=True, nullable=False)
    agent_count = Column(Integer, nullable=False)
    deleted = Column(Boolean, nullable=False, default=False)
    __table_args__ = (UniqueConstraint('id', 'connection_id', 'group_name'),)


class RawWazuhGroup:
    name: str
    count: int

    def __init__(self, data: dict):
        self.name = data['name']
        self.count = data['count']
