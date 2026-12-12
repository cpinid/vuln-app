from pydantic import BaseModel


class AgentResponse(BaseModel):
    """Inventario de un agente, incluidos los que no tienen vulnerabilidades."""

    id: int
    name: str
    status: str
    connection_id: int
    connection: str
    groups: list[str]
    vulnerability_count: int
