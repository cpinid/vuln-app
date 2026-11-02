from sqlalchemy import (
    Column,
    Integer,
    ForeignKey
)

from app.db import Base


class UserGroups(Base):
    __tablename__ = "user_groups"
    user_id = Column(Integer, ForeignKey("users.id"), primary_key=True, nullable=False)
    group_id = Column(Integer, ForeignKey("groups.id"), primary_key=True, nullable=False)
