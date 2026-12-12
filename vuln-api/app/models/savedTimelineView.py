from app.db import Base
from sqlalchemy import Column, DateTime, ForeignKey, Integer, JSON, String, UniqueConstraint, Index
from sqlalchemy.sql import func


class SavedTimelineView(Base):
    __tablename__ = "saved_timeline_views"

    id = Column(Integer, primary_key=True, autoincrement=True)
    connection_id = Column(Integer, ForeignKey("wazuh_connections.id", ondelete="CASCADE"), nullable=False)
    filter_key = Column(String(64), nullable=False)
    payload = Column(JSON, nullable=False)
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    __table_args__ = (
        UniqueConstraint("connection_id", "filter_key", name="uq_saved_timeline_view_key"),
        Index("ix_saved_timeline_views_lookup", "connection_id", "filter_key", "updated_at"),
    )
