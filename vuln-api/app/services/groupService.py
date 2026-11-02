from typing import Any

from psycopg.types import none
from sqlalchemy.orm import Session

from app.models.userGroupsModel import UserGroups
from app.models.wazuhGroupModel import WazuhGroup
from app.schemas.groupSchema import GroupResponse, UserGroupsResponse
from app.services import usersService, wazuhService


def get_all_users_groups(db: Session) -> dict[int, list[int]]:
    # connections = wazuhService.get_all_wazuh_connections_in_db(db)
    # conn_names = {c.id: c.name for c in connections}

    # groups = find_all_groups(db)
    # group_lookup = {g.id: g for g in groups}

    user_groups = db.query(UserGroups).all()

    group_list = {}
    for user_group in user_groups:
        groups = group_list.get(user_group.user_id, [])
        # group = group_lookup[user_group.group_id]
        # conn = conn_names[group.connection_id]
        # groups.append(GroupResponse(name=group.group_name, connection=conn))
        groups.append(user_group.group_id)
        group_list[user_group.user_id] = groups
    return group_list

def get_all_groups(db: Session) -> dict[int, GroupResponse]:
    connections = wazuhService.get_all_wazuh_connections_in_db(db)
    conn_names = {c.id: c.name for c in connections}

    groups = find_all_groups(db)

    group_list = {}
    for group in groups:
        conn = conn_names[group.connection_id]
        group_list[group.id] = (GroupResponse(id=group.id, name=group.group_name, connection=conn, agent_count=group.agent_count))
    return group_list

def find_all_groups(db: Session) -> list[WazuhGroup]:
    groups = db.query(WazuhGroup).all()
    return groups