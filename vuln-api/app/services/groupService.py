from sqlalchemy.orm import Session

from app.models.userGroupsModel import UserGroups
from app.models.wazuhGroupModel import WazuhGroup
from app.schemas.groupSchema import GroupResponse
from app.services import wazuhService


def get_all_users_groups(db: Session) -> dict[int, list[int]]:
    user_groups = db.query(UserGroups).all()

    group_list = {}
    for user_group in user_groups:
        groups = group_list.get(user_group.user_id, [])
        groups.append(user_group.group_id)
        group_list[user_group.user_id] = groups
    return group_list


def get_all_groups(db: Session) -> dict[int, GroupResponse]:
    connections = wazuhService.get_all_wazuh_connections_in_db(db)
    conn_names = {c.id: c.name for c in connections}

    groups = find_all_groups(db)

    group_list = {}
    for group in groups:
        # Los datos históricos pueden contener grupos huérfanos de conexiones
        # eliminadas antes de que existiera la limpieza en cascada.
        conn = conn_names.get(group.connection_id)
        if conn is None:
            continue
        group_list[group.id] = (
            GroupResponse(id=group.id, name=group.group_name, connection=conn, agent_count=group.agent_count))
    return group_list


def find_all_groups(db: Session) -> list[WazuhGroup]:
    groups = db.query(WazuhGroup).all()
    return groups


def set_user_groups(user_id: int, groups: list[int], db: Session):
    db.query(UserGroups).filter(UserGroups.user_id==user_id).delete()
    for group in groups:
        db.add(UserGroups(user_id=user_id, group_id=group))
    db.commit()
