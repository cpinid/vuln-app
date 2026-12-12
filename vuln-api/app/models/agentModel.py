from sqlalchemy import Column, ForeignKey, Index, Integer, String, Table
from sqlalchemy.orm import relationship

from app.db import Base


# Estados que reporta el Wazuh Manager para un agente.
AGENT_STATUSES = {"active", "disconnected", "pending", "never_connected", "unknown"}


# Relación muchos a muchos: un agente puede tener varios grupos y un grupo,
# varios agentes. Cada fila representa una asociación, no un agente nuevo.
# La clave primaria compuesta impide repetir la misma pareja agente/grupo.
agent_groups = Table(
    "agent_groups",
    Base.metadata,
    # agent_id apunta al único identificador que guardamos del agente: agents.id.
    Column("agent_id", Integer, ForeignKey("agents.id"), primary_key=True),
    Column("group_id", Integer, ForeignKey("groups.id"), primary_key=True),
)


class WazuhAgent(Base):
    __tablename__ = "agents"
    # El nombre identifica al agente dentro de su conexión. Otros servidores
    # pueden tener agentes con el mismo nombre sin compartir el registro local.
    __table_args__ = (Index("uniq_agent_connection_name", "connection_id", "name", unique=True),)

    # ID local generado por la BD al insertar; es el que usa agent_groups.
    id = Column(Integer, primary_key=True, autoincrement=True)
    # Identifica la conexión guardada desde la que se obtuvo el agente.
    connection_id = Column(Integer, ForeignKey("wazuh_connections.id"), nullable=False, index=True)
    name = Column(String, nullable=False)
    # Estado operacional reportado por el Manager: active, disconnected, etc.
    status = Column(String(32), nullable=False, default="unknown", server_default="unknown")

    # Permite navegar en Python: agente.connection y conexion.agents.
    connection = relationship("WazuhConnection", back_populates="agents")
    # secondary indica la tabla intermedia. SQLAlchemy inserta o elimina sus filas
    # al cambiar agente.groups; back_populates enlaza el lado inverso grupo.agents.
    groups = relationship("WazuhGroup", secondary=agent_groups, back_populates="agents")


# Representación temporal del JSON de GET /agents; no crea una tabla en la BD.
# Solo tomamos nombre y grupos; ignoramos el identificador original de Wazuh.
class RawWazuhAgent:
    def __init__(self, data: dict):
        self.name = data["name"]
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("Nombre de agente inválido")
        # Wazuh devuelve nombres de grupos. Luego se buscan sus IDs locales
        # dentro de la misma conexión. Si el agente no tiene grupos, usamos [].
        self.groups = data.get("group") or []
        if not isinstance(self.groups, list) or any(not isinstance(g, str) for g in self.groups):
            raise ValueError("Grupos de agente inválidos")
        # Estado del agente. Si Wazuh no lo envía o trae un valor desconocido,
        # se conserva como "unknown" en vez de rechazar el inventario completo.
        status = data.get("status", "unknown")
        if not isinstance(status, str) or status.strip().lower() not in AGENT_STATUSES:
            status = "unknown"
        self.status = status.strip().lower()
