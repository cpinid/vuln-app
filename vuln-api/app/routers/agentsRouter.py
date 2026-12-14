from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.orm import Session, selectinload

from app.db import get_db
from app.models.agentModel import WazuhAgent
from app.models.userGroupsModel import UserGroups
from app.models.userModel import User
from app.models.wazuhConnection import WazuhConnection
from app.models.wazuhGroupModel import WazuhGroup
from app.models.wazuhVulnerabilityModel import WazuhVulnerability
from app.schemas.agentSchema import AgentResponse
from app.services.authService import get_current_user

router = APIRouter(prefix="/agents", tags=["Agents"])


@router.get("", response_model=list[AgentResponse])
def list_agents(
    current_user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
):
    """Lista el inventario de agentes, incluidos los que no tienen vulnerabilidades.

    Un administrador ve todos los agentes. Un usuario normal solo ve los agentes
    que pertenecen a alguno de sus grupos asignados.
    """
    agents = (
        db.query(WazuhAgent)
        .options(selectinload(WazuhAgent.groups))
        .order_by(WazuhAgent.connection_id, WazuhAgent.name)
        .all()
    )
    if not agents:
        return []

    connection_names = {
        connection.id: connection.name
        for connection in db.query(WazuhConnection).all()
    }

    # Conteo de vulnerabilidades por (conexión, agente) en una sola consulta.
    # Los agentes sin filas en el resultado quedan con 0, que es justo lo que
    # necesitamos para mostrar el inventario completo.
    vulnerability_counts = {
        (connection_id, agent_name): count
        for connection_id, agent_name, count in (
            db.query(
                WazuhVulnerability.connection_id,
                WazuhVulnerability.agent_name,
                func.count(WazuhVulnerability.id),
            )
            .group_by(WazuhVulnerability.connection_id, WazuhVulnerability.agent_name)
            .all()
        )
    }

    allowed_groups = None
    if current_user.role != "admin":
        group_ids = [
            row.group_id
            for row in db.query(UserGroups)
            .filter(UserGroups.user_id == current_user.id)
            .all()
        ]
        if not group_ids:
            return []
        allowed_groups = {
            (group.connection_id, group.group_name)
            for group in db.query(WazuhGroup)
            .filter(WazuhGroup.id.in_(group_ids), WazuhGroup.deleted.is_(False))
            .all()
        }

    result = []
    for agent in agents:
        active_groups = [group for group in agent.groups if not group.deleted]
        if allowed_groups is not None and not any(
            (group.connection_id, group.group_name) in allowed_groups
            for group in active_groups
        ):
            continue
        result.append(
            AgentResponse(
                id=agent.id,
                name=agent.name,
                status=agent.status or "unknown",
                connection_id=agent.connection_id,
                connection=connection_names.get(agent.connection_id, str(agent.connection_id)),
                groups=sorted(group.group_name for group in active_groups),
                vulnerability_count=vulnerability_counts.get(
                    (agent.connection_id, agent.name), 0
                ),
            )
        )
    return result
