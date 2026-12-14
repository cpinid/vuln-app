from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import requests

from app.core.exceptions import InvalidError, RoleCantDo
from app.db import Base
from app.main import app
from app.models import WazuhAgent, WazuhConnection, WazuhGroup, WazuhVulnerability
from app.models.userGroupsModel import UserGroups
from app.models.agentModel import RawWazuhAgent, agent_groups
from app.models.wazuhGroupModel import RawWazuhGroup
from app.services import wazuhService
from app.services.authService import get_current_user
from app.services.cryptoService import encrypt


@pytest.fixture(autouse=True)
def allow_test_domains(monkeypatch):
    """verify_domain exige HTTPS y un host permitido; los tests usan hosts ficticios."""
    monkeypatch.setattr(
        wazuhService,
        "DOMAINS_ALLOWLIST",
        wazuhService.DOMAINS_ALLOWLIST | {"selected", "other", "first", "second"},
    )


@pytest.fixture
def connection_factory(db_session):
    def create(name="selected"):
        conn = WazuhConnection(
            name=name, indexer_url=f"https://{name}:9200", indexer_user="indexer-user",
            indexer_password=encrypt("indexer-password"), server_url=f"https://{name}:55000/",
            server_user="server-user", server_password=encrypt("server-password"), is_active=True,
        )
        db_session.add(conn)
        db_session.commit()
        return conn
    return create


def response(items, **extra):
    return Mock(status_code=200, json=lambda: {
        "error": 0,
        "data": {"affected_items": items, "total_affected_items": len(items), **extra},
    })


@pytest.fixture
def server(monkeypatch):
    wazuhService.token_list.clear()
    auth = Mock(return_value=Mock(json=lambda: {"data": {"token": "server-token"}}))
    get = Mock()
    monkeypatch.setattr(wazuhService.requests, "post", auth)
    monkeypatch.setattr(wazuhService.requests, "get", get)
    yield auth, get
    wazuhService.token_list.clear()


@pytest.fixture
def admin_client(client):
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(role="admin")
    yield client
    app.dependency_overrides.pop(get_current_user, None)


def test_fetch_agents_uses_selected_server_credentials_and_all_pages(connection_factory, server):
    conn = connection_factory()
    auth, get = server
    get.side_effect = [
        response([{"id": "001", "name": "first", "group": ["linux"]}], total_affected_items=2),
        response([{"name": "second"}], total_affected_items=2),
    ]
    agents = wazuhService.fetch_all_agents(conn)
    assert [(a.name, a.groups) for a in agents] == [
        ("first", ["linux"]), ("second", []),
    ]
    assert all(not hasattr(agent, "agent_id") for agent in agents)
    assert auth.call_args.args == ("https://selected:55000/security/user/authenticate",)
    assert auth.call_args.kwargs["headers"] == wazuhService.get_auth_header("server-user", "server-password")
    assert get.call_count == 2
    for offset, call in enumerate(get.call_args_list):
        assert call.args == ("https://selected:55000/agents",)
        assert call.kwargs["headers"]["Authorization"] == "Bearer server-token"
        assert call.kwargs["params"] == {"offset": offset, "limit": 500, "sort": "name"}


@pytest.mark.parametrize("bad_response", [
    {"error": 1000, "data": {"affected_items": [], "total_affected_items": 0}},
    {"data": {"affected_items": [], "total_affected_items": 1}},
    {"data": {"affected_items": [], "total_affected_items": 0, "total_failed_items": 1}},
    {"data": {"affected_items": [{"id": "001"}], "total_affected_items": 1}},
    {"data": {"affected_items": [{"name": "  "}], "total_affected_items": 1}},
    {"data": {"affected_items": [{"id": "001", "name": "bad", "group": "linux"}], "total_affected_items": 1}},
])
def test_fetch_agents_rejects_invalid_or_partial_responses(connection_factory, server, bad_response):
    server[1].return_value = Mock(json=lambda: bad_response)
    conn = connection_factory()
    with pytest.raises(InvalidError):
        wazuhService.fetch_all_agents(conn)


def test_agents_have_generated_ids_and_many_to_many_groups(db_session, connection_factory):
    conn = connection_factory()
    wazuhService.process_wazuh_groups(db_session, conn.id, [
        RawWazuhGroup({"name": "linux", "count": 2}), RawWazuhGroup({"name": "servers", "count": 1}),
    ])
    wazuhService.process_wazuh_agents(db_session, conn.id, [
        RawWazuhAgent({"id": "001", "name": "one", "group": ["linux", "servers", "linux"]}),
        RawWazuhAgent({"id": "002", "name": "two", "group": ["linux"]}),
        RawWazuhAgent({"id": "000", "name": "manager"}),
    ])
    db_session.commit()
    agents = db_session.query(WazuhAgent).order_by(WazuhAgent.name).all()
    assert len({agent.id for agent in agents}) == 3
    assert all(isinstance(agent.id, int) for agent in agents)
    assert agents[0].groups == []
    assert {g.group_name for g in agents[1].groups} == {"linux", "servers"}
    assert {a.id for a in db_session.query(WazuhGroup).filter_by(group_name="linux").one().agents} == {
        a.id for a in agents[1:]
    }
    assert len(db_session.execute(agent_groups.select()).all()) == 3
    assert "vulnerabilities" not in WazuhAgent.__mapper__.relationships
    assert set(WazuhAgent.__table__.columns.keys()) == {"id", "connection_id", "name", "status"}
    assert "agent" not in Base.metadata.tables["wazuh_vulnerabilities"].columns


def test_resync_by_name_replaces_groups_without_using_wazuh_id(db_session, connection_factory):
    conn = connection_factory()
    groups = [RawWazuhGroup({"name": name, "count": 1}) for name in ("linux", "servers")]
    wazuhService.process_wazuh_groups(db_session, conn.id, groups)
    wazuhService.process_wazuh_agents(db_session, conn.id, [
        RawWazuhAgent({"id": "001", "name": "host", "group": ["linux"]}),
    ])
    db_session.commit()
    local_id = db_session.query(WazuhAgent).one().id
    for names in (["servers"], []):
        wazuhService.process_wazuh_agents(db_session, conn.id, [
            RawWazuhAgent({"id": "999", "name": "host", "group": names}),
        ])
        db_session.commit()
        agent = db_session.query(WazuhAgent).one()
        assert (agent.id, agent.name) == (local_id, "host")
        assert [g.group_name for g in agent.groups] == names


def test_renamed_agent_gets_new_local_id(db_session, connection_factory):
    conn = connection_factory()
    wazuhService.process_wazuh_agents(db_session, conn.id, [RawWazuhAgent({"name": "old"})])
    db_session.commit()
    old_id = db_session.query(WazuhAgent).one().id
    wazuhService.process_wazuh_agents(db_session, conn.id, [RawWazuhAgent({"name": "new"})])
    db_session.commit()
    assert db_session.query(WazuhAgent).count() == 2
    assert db_session.query(WazuhAgent).filter_by(name="old").one().id == old_id
    assert db_session.query(WazuhAgent).filter_by(name="new").one().id != old_id


def test_agents_and_groups_are_isolated_by_connection(db_session, connection_factory):
    for name in ("first", "second"):
        conn = connection_factory(name)
        wazuhService.process_wazuh_groups(db_session, conn.id, [RawWazuhGroup({"name": "linux", "count": 1})])
        wazuhService.process_wazuh_agents(db_session, conn.id, [
            RawWazuhAgent({"id": "001", "name": "same-name", "group": ["linux"]}),
        ])
    db_session.commit()
    agents = db_session.query(WazuhAgent).all()
    assert len(agents) == 2
    assert agents[0].id != agents[1].id
    assert agents[0].groups[0].id != agents[1].groups[0].id
    assert all(a.groups[0].connection_id == a.connection_id for a in agents)


def test_unknown_group_does_not_link_another_connections_group(db_session, connection_factory):
    other = connection_factory("other")
    conn = connection_factory()
    wazuhService.process_wazuh_groups(db_session, other.id, [RawWazuhGroup({"name": "linux", "count": 1})])
    agents = [RawWazuhAgent({"id": "001", "name": "one", "group": ["linux"]})]
    with pytest.raises(InvalidError):
        wazuhService.process_wazuh_agents(db_session, conn.id, agents)
    assert db_session.query(WazuhAgent).count() == 0


def test_selected_connection_sync_persists_agents(admin_client, db_session, connection_factory, server, monkeypatch):
    conn = connection_factory()
    connection_factory("other")
    server[1].side_effect = [
        response([{"name": "linux", "count": 1}]),
        response([{"id": "001", "name": "host", "group": ["linux"]}]),
    ]
    monkeypatch.setattr("app.routers.connectionsRouter.fetch_all_vulns", lambda *args: [])
    result = admin_client.post(f"/wazuh-connections/{conn.id}/sync")
    assert result.status_code == 200
    assert result.json() == {"synced": 0, "connection": "selected", "groups": 1, "agents": 1}
    agent = db_session.query(WazuhAgent).one()
    assert (agent.name, agent.connection_id) == ("host", conn.id)
    assert [g.group_name for g in agent.groups] == ["linux"]


def test_sync_rolls_back_inventory_if_indexer_fails(admin_client, db_session, connection_factory, server, monkeypatch):
    conn = connection_factory()
    server[1].side_effect = [
        response([{"name": "linux", "count": 1}]),
        response([{"id": "001", "name": "host", "group": ["linux"]}]),
    ]
    def fail(*args):
        raise requests.exceptions.ConnectionError("unavailable")
    monkeypatch.setattr("app.routers.connectionsRouter.fetch_all_vulns", fail)
    result = admin_client.post(f"/wazuh-connections/{conn.id}/sync")
    assert result.status_code == 502
    assert db_session.query(WazuhAgent).count() == 0
    assert db_session.query(WazuhGroup).count() == 0


def test_sync_inventory_fetch_failure_preserves_existing_memberships(db_session, connection_factory, server):
    conn = connection_factory()
    wazuhService.process_wazuh_groups(db_session, conn.id, [RawWazuhGroup({"name": "linux", "count": 1})])
    wazuhService.process_wazuh_agents(db_session, conn.id, [
        RawWazuhAgent({"id": "001", "name": "host", "group": ["linux"]}),
    ])
    db_session.commit()
    server[1].side_effect = [response([]), requests.exceptions.Timeout("unavailable")]
    with pytest.raises(requests.exceptions.Timeout):
        wazuhService.sync_agents_and_groups(db_session, conn)
    assert not db_session.query(WazuhGroup).one().deleted
    assert len(db_session.query(WazuhAgent).one().groups) == 1


def test_connection_delete_cleans_up_agent_memberships(admin_client, db_session, connection_factory):
    conn = connection_factory()
    wazuhService.process_wazuh_groups(db_session, conn.id, [RawWazuhGroup({"name": "linux", "count": 1})])
    wazuhService.process_wazuh_agents(db_session, conn.id, [
        RawWazuhAgent({"id": "001", "name": "host", "group": ["linux"]}),
    ])
    db_session.commit()
    result = admin_client.delete(f"/wazuh-connections/{conn.id}")
    assert result.status_code == 200
    assert db_session.query(WazuhAgent).count() == 0
    assert db_session.execute(agent_groups.select()).all() == []


def test_sync_requires_authentication(client, connection_factory, server):
    conn = connection_factory()
    assert client.post(f"/wazuh-connections/{conn.id}/sync").status_code == 401
    server[0].assert_not_called()
    server[1].assert_not_called()


def test_sync_requires_admin(admin_client, connection_factory, server):
    conn = connection_factory()
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(role="user")
    with pytest.raises(RoleCantDo):
        admin_client.post(f"/wazuh-connections/{conn.id}/sync")
    server[0].assert_not_called()
    server[1].assert_not_called()


@pytest.mark.parametrize("background", [False, True])
def test_sync_all_includes_agent_inventory(background, admin_client, db_session, connection_factory, server, monkeypatch):
    from app.routers import vulnsRouter

    conn = connection_factory()
    server[1].side_effect = [
        response([{"name": "linux", "count": 1}]),
        response([{"id": "001", "name": "host", "group": ["linux"]}]),
    ]
    monkeypatch.setattr(vulnsRouter, "fetch_all_vulns", lambda *args: [])
    monkeypatch.setattr(wazuhService, "fetch_all_vulns", lambda *args: [])
    monkeypatch.setattr(vulnsRouter, "SessionLocal", lambda: db_session)
    monkeypatch.setattr(vulnsRouter, "sync_state", {"running": False})
    result = admin_client.post("/vulns/sync-all", params={"background": background})
    if background:
        assert result.status_code == 202
        results = admin_client.get("/vulns/sync-status").json()["results"]
    else:
        assert result.status_code == 200
        results = result.json()
    assert results == [{"connection": conn.name, "synced": 0, "groups": 1, "agents": 1, "ok": True}]
    assert db_session.query(WazuhAgent).one().name == "host"


def test_list_vulns_filtered_by_user_groups(client, db_session, connection_factory):
    conn = connection_factory()
    wazuhService.process_wazuh_groups(db_session, conn.id, [
        RawWazuhGroup({"name": "linux", "count": 1}),
        RawWazuhGroup({"name": "windows", "count": 1}),
    ])
    wazuhService.process_wazuh_agents(db_session, conn.id, [
        RawWazuhAgent({"id": "001", "name": "host-linux", "group": ["linux"]}),
        RawWazuhAgent({"id": "002", "name": "host-win", "group": ["windows"]}),
    ])
    vuln_linux = WazuhVulnerability(
        connection_id=conn.id, agent_id="001", agent_name="host-linux", cve_id="CVE-2023-0001", status="ACTIVE"
    )
    vuln_win = WazuhVulnerability(
        connection_id=conn.id, agent_id="002", agent_name="host-win", cve_id="CVE-2023-0002", status="ACTIVE"
    )
    db_session.add_all([vuln_linux, vuln_win])
    db_session.commit()

    # 1. Usuario normal sin grupos asignados: no ve ninguna vulnerabilidad
    user_no_groups = SimpleNamespace(id=99, role="user")
    app.dependency_overrides[get_current_user] = lambda: user_no_groups
    res = client.get("/vulns")
    assert res.status_code == 200
    assert res.json() == []
    assert res.headers.get("X-Total-Count") == "0"

    # 2. Asignar al usuario el grupo 'linux'
    linux_group = db_session.query(WazuhGroup).filter_by(group_name="linux").one()
    db_session.add(UserGroups(user_id=user_no_groups.id, group_id=linux_group.id))
    db_session.commit()

    res = client.get("/vulns")
    assert res.status_code == 200
    data = res.json()
    assert len(data) == 1
    assert data[0]["agent_name"] == "host-linux"
    assert data[0]["cve_id"] == "CVE-2023-0001"
    assert data[0]["agent_groups"] == ["linux"]

    # 3. Usuario administrador: ve todas
    admin_user = SimpleNamespace(id=1, role="admin")
    app.dependency_overrides[get_current_user] = lambda: admin_user
    res_admin = client.get("/vulns")
    assert res_admin.status_code == 200
    assert len(res_admin.json()) == 2
    app.dependency_overrides.pop(get_current_user, None)


# Inventario de agentes (GET /agents)

def _seed_inventory(db_session, connection_factory):
    conn = connection_factory()
    wazuhService.process_wazuh_groups(db_session, conn.id, [
        RawWazuhGroup({"name": "linux", "count": 2}),
        RawWazuhGroup({"name": "windows", "count": 1}),
    ])
    wazuhService.process_wazuh_agents(db_session, conn.id, [
        RawWazuhAgent({"id": "001", "name": "host-linux", "group": ["linux"], "status": "active"}),
        RawWazuhAgent({"id": "002", "name": "host-win", "group": ["windows"], "status": "disconnected"}),
    ])
    # Solo host-linux tiene vulnerabilidades; host-win debe aparecer con 0.
    db_session.add(WazuhVulnerability(
        connection_id=conn.id, agent_id="001", agent_name="host-linux",
        cve_id="CVE-2023-0001", status="ACTIVE", package_name="pkg", package_version="1",
    ))
    db_session.commit()
    return conn


def test_list_agents_includes_agents_without_vulnerabilities(admin_client, db_session, connection_factory):
    _seed_inventory(db_session, connection_factory)

    res = admin_client.get("/agents")
    assert res.status_code == 200
    agents = {agent["name"]: agent for agent in res.json()}

    assert set(agents) == {"host-linux", "host-win"}
    assert agents["host-linux"]["status"] == "active"
    assert agents["host-linux"]["vulnerability_count"] == 1
    assert agents["host-linux"]["groups"] == ["linux"]
    assert agents["host-win"]["status"] == "disconnected"
    assert agents["host-win"]["vulnerability_count"] == 0


def test_list_agents_scoped_by_user_groups(client, db_session, connection_factory):
    _seed_inventory(db_session, connection_factory)

    # Usuario sin grupos: inventario vacío.
    user = SimpleNamespace(id=50, role="user")
    app.dependency_overrides[get_current_user] = lambda: user
    assert client.get("/agents").json() == []

    # Con el grupo 'windows' asignado solo ve host-win.
    windows = db_session.query(WazuhGroup).filter_by(group_name="windows").one()
    db_session.add(UserGroups(user_id=user.id, group_id=windows.id))
    db_session.commit()

    data = client.get("/agents").json()
    assert [agent["name"] for agent in data] == ["host-win"]
    app.dependency_overrides.pop(get_current_user, None)

