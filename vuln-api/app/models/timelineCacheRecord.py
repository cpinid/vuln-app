from app.db import Base
from sqlalchemy import Column, DateTime, ForeignKey, Index, Integer, JSON, String, UniqueConstraint


class TimelineCacheRecord(Base):
    __tablename__ = "timeline_cache_records"

    id = Column(Integer, primary_key=True, autoincrement=True)
    connection_id = Column(Integer, ForeignKey("wazuh_connections.id", ondelete="CASCADE"), nullable=False)
    # No FK to the hypertable: Timescale requires its partition key in unique constraints.
    vulnerability_id = Column(Integer, nullable=False)
    agent_name = Column(String, nullable=True)
    cve_id = Column(String, nullable=False)
    status = Column(String, nullable=False)
    first_seen = Column(DateTime(timezone=True), nullable=True)
    payload = Column(JSON, nullable=False)

    __table_args__ = (
        UniqueConstraint("connection_id", "vulnerability_id", name="uq_timeline_cache_vulnerability"),
        Index("ix_timeline_cache_page", "connection_id", "id"),
        Index("ix_timeline_cache_agent", "connection_id", "agent_name", "id"),
        Index("ix_timeline_cache_cve", "connection_id", "cve_id", "id"),
        Index("ix_timeline_cache_status", "connection_id", "status", "id"),
        Index("ix_timeline_cache_date", "connection_id", "first_seen", "id"),
    )
