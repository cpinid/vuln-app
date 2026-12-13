from app.models import User, WazuhConnection, WazuhGroup
from app.models.userGroupsModel import UserGroups
from app.services import groupService
from app.services.cryptoService import encrypt, hash_password


def _connection(db, name="conn"):
    conn = WazuhConnection(
        name=name,
        indexer_url="https://wazuh.local:9200",
        indexer_user="admin",
        indexer_password=encrypt("secret"),
        server_url="https://wazuh.local:55000",
        server_user="admin",
        server_password=encrypt("secret"),
        is_active=True,
    )
    db.add(conn)
    db.commit()
    db.refresh(conn)
    return conn


def _user(db, username="analyst"):
    user = User(
        username=username,
        password_hash=hash_password("secret"),
        is_active=True,
        role="user",
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def test_get_all_groups_skips_groups_from_deleted_connections(db_session):
    conn = _connection(db_session)
    valid = WazuhGroup(connection_id=conn.id, group_name="linux", agent_count=2, deleted=False)
    orphan = WazuhGroup(connection_id=999, group_name="huérfano", agent_count=1, deleted=False)
    db_session.add_all([valid, orphan])
    db_session.commit()

    result = groupService.get_all_groups(db_session)

    assert list(result) == [valid.id]
    assert result[valid.id].name == "linux"
    assert result[valid.id].connection == "conn"
    assert result[valid.id].agent_count == 2


def test_set_user_groups_replaces_previous_assignments(db_session):
    user = _user(db_session)
    conn = _connection(db_session)
    first = WazuhGroup(connection_id=conn.id, group_name="linux", agent_count=1)
    second = WazuhGroup(connection_id=conn.id, group_name="windows", agent_count=1)
    db_session.add_all([first, second])
    db_session.commit()

    groupService.set_user_groups(user.id, [first.id, second.id], db_session)
    assert groupService.get_all_users_groups(db_session) == {user.id: [first.id, second.id]}

    groupService.set_user_groups(user.id, [second.id], db_session)
    assert groupService.get_all_users_groups(db_session) == {user.id: [second.id]}
    assert db_session.query(UserGroups).count() == 1
