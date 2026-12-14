import pytest
import os

os.environ["ENCRYPTION_KEY"] = "V3pXU0Y1ZzV3S09SclpIbmVyeXpZREp3Y0p6S2pYUTQ="
os.environ["SECRET_KEY"] = "supersecret"
from unittest.mock import patch
from app.models import User, WazuhConnection, WazuhVulnerability, VulnerabilityHistory, WazuhAgent
from app.services.cryptoService import hash_password, encrypt
from app.core.exceptions import UserNotFoundError
from datetime import datetime


@pytest.fixture(autouse=True)
def mock_agent_inventory(monkeypatch):
    # Estos tests validan vulnerabilidades; el inventario se prueba en test_agents.py.
    for module in ("connectionsRouter", "vulnsRouter"):
        monkeypatch.setattr(f"app.routers.{module}.sync_agents_and_groups", lambda db, conn: (0, 0))


#helpers

def _create_user(db, username="admin", password="admin", is_active=True, role = "admin"):
    user = User(username=username, password_hash=hash_password(password), is_active=is_active, role=role)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def _get_headers(client, username="admin", password="admin"):
    res = client.post("/auth/login", data={"username": username, "password": password})
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _create_connection(db, name="test-conn", is_active=True):
    conn = WazuhConnection(
        name=name,
        indexer_url="https://wazuh.local:9200",
        indexer_user="admin",
        indexer_password=encrypt("secret"),
        server_url="https://wazuh.local:55000",
        server_user="admin",
        server_password=encrypt("secret"),
        is_active=is_active,
    )
    db.add(conn)
    db.commit()
    db.refresh(conn)
    return conn


def _raw_vuln(cve="CVE-2023-9999", severity="High"):
    return [{
        "agent": {"id": "001", "name": "host-1"},
        "host": {"os": {"full": "Ubuntu 22.04", "platform": "ubuntu", "version": "22.04"}},
        "package": {"name": "curl", "version": "7.81", "type": "deb", "architecture": "amd64"},
        "vulnerability": {
            "id": cve, "severity": severity,
            "score": {"base": 6.0, "version": "3.1"},
            "detected_at": None, "published_at": None,
            "description": "desc", "reference": "https://ref",
            "scanner": {"vendor": "wazuh"},
        },
    }]


MOCK_VULN = [
    {
        "agent": {"id": "001", "name": "agent-1"},
        "host": {"os": {"full": "Ubuntu 22.04", "platform": "ubuntu", "version": "22.04"}},
        "package": {"name": "openssl", "version": "1.1.1", "type": "deb", "architecture": "amd64"},
        "vulnerability": {
            "id": "CVE-2023-0001", "severity": "High",
            "score": {"base": 7.5, "version": "3.1"},
            "detected_at": None, "published_at": None,
            "description": "Test vuln", "reference": "https://nvd.nist.gov",
            "scanner": {"vendor": "wazuh"},
        },
    }
]


#auth

def test_login_fail(client):
    with pytest.raises(UserNotFoundError):
        client.post("/auth/login", data={"username": "wrong", "password": "password"})

def test_login_inactive_user(client, db_session):
    _create_user(db_session, is_active=False)
    res = client.post("/auth/login", data={"username": "admin", "password": "admin"})
    assert res.status_code == 200

def test_login_success(client, db_session):
    _create_user(db_session)
    res = client.post("/auth/login", data={"username": "admin", "password": "admin"})
    assert res.status_code == 200
    assert "access_token" in res.json()


def test_login_unknown_user(client):
    with pytest.raises(UserNotFoundError):
        client.post("/auth/login", data={"username": "ghost", "password": "x"})

def test_protected_route_without_token(client):
    assert client.get("/users/me").status_code == 401


def test_protected_route_invalid_token(client):
    res = client.get("/users/me", headers={"Authorization": "Bearer token.invalido"})
    assert res.status_code == 401


def test_sync_vulnerabilities_unauthorized(client, db_session):
    conn = _create_connection(db_session)
    response = client.post(f"/wazuh-connections/{conn.id}/sync")
    assert response.status_code == 401


@patch("app.routers.connectionsRouter.fetch_all_vulns")
def test_sync_vulnerabilities_success(mock_fetch, client, db_session):
    from app.services.cryptoService import hash_password
    test_user = User(username="admin", password_hash=hash_password("admin"), role="admin", is_active=True)
    db_session.add(test_user)
    conn = WazuhConnection(
        name="test",
        indexer_url="https://wazuh.local:9200",
        indexer_user="admin",
        indexer_password=encrypt("secret"),
        server_url="https://wazuh.local:55000",
        server_user="admin",
        server_password=encrypt("secret"),
        is_active=True,
    )
    db_session.add(conn)
    db_session.commit()

    login_res = client.post("/auth/login", data={"username": "admin", "password": "admin"})
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    # Envolvemos el resultado en una lista para simular el lote (batch) del generador
    mock_fetch.return_value = [[{
        "agent": {"id": "001", "name": "test-agent"},
        "host": {"os": {"full": "Ubuntu 22.04", "platform": "ubuntu", "version": "22.04"}},
        "package": {"name": "openssl", "version": "1.1.1", "type": "deb", "architecture": "amd64"},
        "vulnerability": {
            "id": "CVE-2023-1234", "severity": "High",
            "score": {"base": 7.5, "version": "3.1"},
            "detected_at": None, "published_at": None,
            "description": "Test", "reference": "https://nvd.nist.gov",
            "scanner": {"vendor": "wazuh"},
        },
    }]]

    sync_res = client.post(f"/wazuh-connections/{conn.id}/sync", headers=headers)
    assert sync_res.status_code == 200
    assert sync_res.json()["synced"] == 1

    get_res = client.get("/vulns", headers=headers)
    assert len(get_res.json()) == 1
    vuln_item = get_res.json()[0]
    assert vuln_item["cve_id"] == "CVE-2023-1234"
    assert vuln_item.get("connection_name") == "test"
    assert vuln_item["first_seen"] is not None
    assert vuln_item["last_seen"] is not None
    assert vuln_item["first_seen"] == vuln_item["last_seen"]


def test_change_password_success(client, db_session):
    user = _create_user(db_session)
    user.is_active = False
    db_session.commit()
    res_change = client.post("/auth/change-password",
                json={"old_password": "admin", "new_password": "Nueva123!", "confirm_password": "Nueva123!"},
                headers=_get_headers(client))
    assert res_change.status_code == 200
    res = client.post("/auth/login", data={"username": "admin", "password": "Nueva123!"})
    assert res.status_code == 200


def test_inactive_user_token_cannot_access_api(client, db_session):
    user = _create_user(db_session)
    user.is_active = False
    db_session.commit()
    headers = _get_headers(client)
    assert client.get("/users/me", headers=headers).status_code == 403
    # La misma cuenta puede completar el flujo inicial de activación.
    response = client.post(
        "/auth/change-password",
        json={"old_password": "admin", "new_password": "Nueva123!", "confirm_password": "Nueva123!"},
        headers=headers,
    )
    assert response.status_code == 200

#Este test debe cambiar PARA CUANDO ESTE EL FRONT IMPLEMENTADO EL MODIFICAR PERFIL!
def test_change_password_wrong_old(client, db_session):
    _create_user(db_session)
    res = client.post("/auth/change-password",
                      json={"old_password": "incorrecta", "new_password": "Nueva123!", "confirm_password": "Nueva123!"},
                      headers=_get_headers(client))
    assert res.status_code == 403


def test_change_password_same_as_old(client, db_session):
    _create_user(db_session)
    res = client.post("/auth/change-password",
                      json={"old_password": "admin", "new_password": "admin", "confirm_password": "admin"},
                      headers=_get_headers(client))
    assert res.status_code == 400


def test_change_password_unauthenticated(client):
    res = client.post("/auth/change-password",
                      json={"old_password": "admin", "new_password": "Nueva123!", "confirm_password": "Nueva123!"})
    assert res.status_code == 401

def test_change_password_mismatch(client, db_session):
    _create_user(db_session)
    res = client.post("/auth/change-password",
                      json={"old_password": "admin", "new_password": "Nueva123!", "confirm_password": "Otra456!"},
                      headers=_get_headers(client))
    assert res.status_code == 400


#users me

def test_get_me(client, db_session):
    _create_user(db_session)
    res = client.get("/users/me", headers=_get_headers(client))
    assert res.status_code == 200
    assert res.json()["username"] == "admin"
    assert res.json()["is_active"] is True


def test_get_me_rejects_inactive_user(client, db_session):
    _create_user(db_session)
    headers = _get_headers(client)
    me = client.get("/users/me", headers=headers).json()

    user = db_session.query(User).filter_by(id=me["id"]).first()
    user.is_active = False
    db_session.commit()

    res = client.get("/users/me", headers=headers)
    assert res.status_code == 403


#users crud

def test_create_user(client, db_session):
    _create_user(db_session)
    res = client.post("/users/management/users", json={"username": "nuevo", "password": "pass123", "role": "admin", "groups": []},
                      headers=_get_headers(client))
    assert res.status_code == 201


def test_create_user_duplicate(client, db_session):
    _create_user(db_session)
    headers = _get_headers(client)
    client.post("/users/management/users", json={"username": "dup", "password": "x", "role": "user", "groups": []}, headers=headers)
    res = client.post("/users/management/users", json={"username": "dup", "password": "y", "role": "user", "groups": []}, headers=headers)
    assert res.status_code == 400


def test_create_user_unauthenticated(client):
    assert client.post("/users/management/users", json={"username": "x", "password": "y", "role": "user"}).status_code == 401


def test_list_users(client, db_session):
    _create_user(db_session)
    res = client.get("/users/management/users", headers=_get_headers(client))
    assert res.status_code == 200
    assert any(u["username"] == "admin" for u in res.json())


def test_delete_user(client, db_session):
    _create_user(db_session)
    headers = _get_headers(client)
    client.post("/users/management/users", json={"username": "todelete", "password": "x", "role": "user", "groups": []}, headers=headers)
    users = client.get("/users/management/users", headers=headers).json()
    target_id = next(u["id"] for u in users if u["username"] == "todelete")
    assert client.delete(f"/users/management/users/{target_id}", headers=headers).status_code == 204


def test_delete_self_forbidden(client, db_session):
    _create_user(db_session)
    headers = _get_headers(client)
    me = client.get("/users/me", headers=headers).json()
    assert client.delete(f"/users/management/users/{me['id']}", headers=headers).status_code == 400


def test_delete_nonexistent_user(client, db_session):
    _create_user(db_session)
    assert client.delete("/users/management/users/9999", headers=_get_headers(client)).status_code == 404


# wazuh connections

def test_list_connections_empty(client, db_session):
    _create_user(db_session)
    res = client.get("/wazuh-connections", headers=_get_headers(client))
    assert res.status_code == 200
    assert res.json() == []


@patch("app.routers.connectionsRouter.test_connection", return_value=True)
def test_create_connection(mock_test, client, db_session, monkeypatch):
    monkeypatch.setattr("app.routers.connectionsRouter.DOMAINS_ALLOWLIST", ["localhost", "wazuh.local"])
    _create_user(db_session)
    payload = {"name": "prod", "indexer_url": "https://wazuh.local:9200",
               "indexer_user": "admin", "indexer_password": "secret", "server_url": "https://wazuh.local:55000",
               "server_user": "admin", "server_password": "secret"}
    res = client.post("/wazuh-connections", json=payload, headers=_get_headers(client))
    assert res.status_code == 201
    mock_test.assert_called_once_with(payload["indexer_url"], payload["indexer_user"], payload["indexer_password"])


def test_create_connection_duplicate_name(client, db_session, monkeypatch):
    monkeypatch.setattr("app.routers.connectionsRouter.DOMAINS_ALLOWLIST", ["localhost", "wazuh.local"])
    _create_user(db_session)
    headers = _get_headers(client)
    payload = {"name": "dup", "indexer_url": "https://wazuh.local:9200", "indexer_user": "u", "indexer_password": "p",
               "server_url": "https://wazuh.local:55000", "server_user": "u", "server_password": "p"}
    client.post("/wazuh-connections", json=payload, headers=headers)
    assert client.post("/wazuh-connections", json=payload, headers=headers).status_code == 400


@patch("app.routers.connectionsRouter.test_connection", return_value=False)
def test_create_connection_fails_when_unreachable(mock_test, client, db_session, monkeypatch):
    monkeypatch.setattr("app.routers.connectionsRouter.DOMAINS_ALLOWLIST", ["localhost", "wazuh.local"])
    _create_user(db_session)
    payload = {"name": "bad", "indexer_url": "https://wazuh.local:9200", "indexer_user": "u", "indexer_password": "p",
               "server_url": "https://wazuh.local:55000", "server_user": "u", "server_password": "p"}
    res = client.post("/wazuh-connections", json=payload, headers=_get_headers(client))
    assert res.status_code == 400
    assert "No se pudo autenticar con el servidor Wazuh" in res.json()["detail"]
    mock_test.assert_called_once()


def test_update_connection(client, db_session, monkeypatch):
    monkeypatch.setattr("app.routers.connectionsRouter.DOMAINS_ALLOWLIST", ["localhost", "wazuh.local"])
    _create_user(db_session)
    conn = _create_connection(db_session)
    res = client.put(f"/wazuh-connections/{conn.id}",
                     json={"name": "updated", "indexer_url": "https://wazuh.local:9200",
                           "indexer_user": "newuser", "indexer_password": "newpass",
                           "server_url": "https://wazuh.local:55000", "server_user": "newuser", "server_password": "newpass"},
                     headers=_get_headers(client))
    assert res.status_code == 200


def test_update_nonexistent_connection(client, db_session):
    _create_user(db_session)
    res = client.put("/wazuh-connections/9999",
                     json={"name": "x", "indexer_url": "https://wazuh.local:9200", "indexer_user": "x", "indexer_password": "x",
                           "server_url": "https://wazuh.local:55000", "server_user": "x", "server_password": "x"},
                     headers=_get_headers(client))
    assert res.status_code == 404


def test_delete_connection(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)
    assert client.delete(f"/wazuh-connections/{conn.id}", headers=_get_headers(client)).status_code == 200


def test_delete_nonexistent_connection(client, db_session):
    _create_user(db_session)
    assert client.delete("/wazuh-connections/9999", headers=_get_headers(client)).status_code == 404


@patch("app.routers.connectionsRouter.test_connection", return_value=True)
def test_test_connection_ok(mock_test, client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)
    res = client.post(f"/wazuh-connections/{conn.id}/test", headers=_get_headers(client))
    assert res.json()["ok"] is True


@patch("app.routers.connectionsRouter.test_connection", return_value=False)
def test_test_connection_fail(mock_test, client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)
    res = client.post(f"/wazuh-connections/{conn.id}/test", headers=_get_headers(client))
    assert res.json()["ok"] is False


def test_test_nonexistent_connection(client, db_session):
    _create_user(db_session)
    assert client.post("/wazuh-connections/9999/test", headers=_get_headers(client)).status_code == 404


# sync per conn

@patch("app.routers.connectionsRouter.fetch_all_vulns", return_value=[MOCK_VULN]) # <-- Lista para el lote
def test_sync_connection_success(mock_fetch, client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)
    res = client.post(f"/wazuh-connections/{conn.id}/sync", headers=_get_headers(client))
    assert res.status_code == 200
    assert res.json()["synced"] == 1


def test_sync_inactive_connection(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session, is_active=False)
    assert client.post(f"/wazuh-connections/{conn.id}/sync",
                       headers=_get_headers(client)).status_code == 400


def test_sync_nonexistent_connection(client, db_session):
    _create_user(db_session)
    assert client.post("/wazuh-connections/9999/sync",
                       headers=_get_headers(client)).status_code == 404


# sync all

@patch("app.routers.vulnsRouter.fetch_all_vulns", return_value=[MOCK_VULN]) # <-- Lista para el lote
def test_sync_all_success(mock_fetch, client, db_session):
    _create_user(db_session)
    _create_connection(db_session, name="conn-1")
    _create_connection(db_session, name="conn-2")
    res = client.post("/vulns/sync-all", headers=_get_headers(client))
    assert len(res.json()) == 2
    assert all(r["ok"] for r in res.json())


@patch("app.routers.vulnsRouter.fetch_all_vulns", side_effect=Exception("unreachable"))
def test_sync_all_partial_failure(mock_fetch, client, db_session):
    _create_user(db_session)
    _create_connection(db_session)
    result = client.post("/vulns/sync-all", headers=_get_headers(client)).json()[0]
    assert result["ok"] is False


def test_sync_all_skips_inactive(client, db_session):
    _create_user(db_session)
    _create_connection(db_session, is_active=False)
    assert client.post("/vulns/sync-all", headers=_get_headers(client)).json() == []


def test_sync_all_unauthenticated(client):
    assert client.post("/vulns/sync-all").status_code == 401


# vulns list

def test_list_vulns_empty(client, db_session):
    _create_user(db_session)
    assert client.get("/vulns", headers=_get_headers(client)).json() == []


def test_list_vulns_unauthenticated(client):
    assert client.get("/vulns").status_code == 401


@patch("app.routers.connectionsRouter.fetch_all_vulns", return_value=[MOCK_VULN]) # <-- Lista para el lote
def test_list_vulns_limit_zero(mock_fetch, client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)
    client.post(f"/wazuh-connections/{conn.id}/sync", headers=_get_headers(client))
    # limit debe ser >= 1; un valor fuera de rango se rechaza con 422.
    assert client.get("/vulns?limit=0", headers=_get_headers(client)).status_code == 422


@patch("app.routers.connectionsRouter.fetch_all_vulns", return_value=[MOCK_VULN]) # <-- Lista para el lote
def test_list_vulns_shows_connection_name(mock_fetch, client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session, name="myconn")
    client.post(f"/wazuh-connections/{conn.id}/sync", headers=_get_headers(client))
    res_list = client.get("/vulns", headers=_get_headers(client)).json()
    assert len(res_list) == 1
    assert res_list[0].get("connection_name") == "myconn"

def test_list_vulns_date_range(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)

    v_old = WazuhVulnerability(
        connection_id=conn.id, status="ACTIVE", cve_id="CVE-OLD",
        agent_id="001", package_name="pkg", package_version="1",
        first_seen=datetime(2024, 1, 1, 12, 0, 0),
    )
    v_new = WazuhVulnerability(
        connection_id=conn.id, status="ACTIVE", cve_id="CVE-NEW",
        agent_id="001", package_name="pkg", package_version="2",
        first_seen=datetime(2025, 6, 1, 12, 0, 0),
    )
    db_session.add_all([v_old, v_new])
    db_session.commit()

    headers = _get_headers(client)

    # since: solo la nueva
    res = client.get("/vulns?first_seen_since=2025-01-01T00:00:00", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert len(data) == 1
    assert data[0]["cve_id"] == "CVE-NEW"
    assert res.headers["x-total-count"] == "1"

    # until: solo la vieja
    res2 = client.get("/vulns?first_seen_until=2025-01-01T00:00:00", headers=headers)
    data2 = res2.json()
    assert len(data2) == 1
    assert data2[0]["cve_id"] == "CVE-OLD"

    # sin filtro: las dos
    assert len(client.get("/vulns", headers=headers).json()) == 2


def test_list_vulns_dwell_and_age(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)

    v = WazuhVulnerability(
        connection_id=conn.id, status="ACTIVE", cve_id="CVE-DWELL",
        agent_id="001", package_name="pkg", package_version="1.0",
        first_seen=datetime(2024, 1, 1, 0, 0, 0),
        last_seen=datetime(2024, 1, 11, 0, 0, 0),
    )
    db_session.add(v)
    db_session.commit()

    data = client.get("/vulns", headers=_get_headers(client)).json()
    assert len(data) == 1
    # 11 - 1 = 10 días, calculado por DwellDays (fallback julianday en SQLite)
    assert data[0]["dwell_time_days"] == pytest.approx(10.0)
    assert data[0]["total_age_days"] is not None
    assert data[0]["total_age_days"] > 0

# fetch vulns

@patch("app.routers.connectionsRouter.fetch_all_vulns")
def test_new_vuln_creates_detected_history(mock_fetch, client, db_session):
    mock_fetch.return_value = [_raw_vuln()] # <-- Lista para el lote
    _create_user(db_session)
    conn = _create_connection(db_session)
    client.post(f"/wazuh-connections/{conn.id}/sync", headers=_get_headers(client))
    actions = [h.action for h in db_session.query(VulnerabilityHistory).all()]
    assert "DETECTED" in actions
    detected_event = db_session.query(VulnerabilityHistory).filter_by(action="DETECTED").first()
    vuln = db_session.query(WazuhVulnerability).first()
    db_session.refresh(conn)
    assert detected_event.timestamp.replace(microsecond=0) == vuln.first_seen.replace(microsecond=0)
    assert conn.last_sync_at is not None


@patch("app.routers.connectionsRouter.fetch_all_vulns")
def test_resolved_vuln_gets_reopened(mock_fetch, client, db_session):
    mock_fetch.return_value = [_raw_vuln()] # <-- Lista para el lote
    _create_user(db_session)
    conn = _create_connection(db_session)
    headers = _get_headers(client)

    # 1ra Sincronización
    client.post(f"/wazuh-connections/{conn.id}/sync", headers=headers)
    vuln = db_session.query(WazuhVulnerability).first()
    vuln.status = "RESOLVED"
    db_session.commit()

    # 2da Sincronización
    client.post(f"/wazuh-connections/{conn.id}/sync", headers=headers)
    db_session.refresh(vuln)

    assert vuln.status == "ACTIVE"
    actions = [h.action for h in db_session.query(VulnerabilityHistory).all()]
    assert "REOPENED" in actions
    assert vuln.first_seen is not None
    assert vuln.last_seen is not None

    # Solución: Ignoramos los microsegundos para que SQLite no rompa la prueba
    assert vuln.last_seen.replace(microsecond=0) >= vuln.first_seen.replace(microsecond=0)


@patch("app.routers.connectionsRouter.fetch_all_vulns")
def test_vuln_resolved_when_absent_from_payload(mock_fetch, client, db_session):
    mock_fetch.return_value = [_raw_vuln()] # <-- Lista para el lote
    _create_user(db_session)
    conn = _create_connection(db_session)
    headers = _get_headers(client)
    client.post(f"/wazuh-connections/{conn.id}/sync", headers=headers)
    mock_fetch.return_value = []
    client.post(f"/wazuh-connections/{conn.id}/sync", headers=headers)
    vuln = db_session.query(WazuhVulnerability).first()
    assert vuln.status == "RESOLVED"
    resolved_at = db_session.query(VulnerabilityHistory).filter_by(action="RESOLVED").first().timestamp
    db_session.refresh(conn)
    assert resolved_at == conn.last_sync_at


@patch("app.routers.connectionsRouter.fetch_all_vulns")
def test_severity_change_logged_in_history(mock_fetch, client, db_session):
    mock_fetch.return_value = [_raw_vuln(severity="Low")] # <-- Lista para el lote
    _create_user(db_session)
    conn = _create_connection(db_session)
    headers = _get_headers(client)
    client.post(f"/wazuh-connections/{conn.id}/sync", headers=headers)
    mock_fetch.return_value = [_raw_vuln(severity="Critical")] # <-- Lista para el lote
    client.post(f"/wazuh-connections/{conn.id}/sync", headers=headers)
    actions = [h.action for h in db_session.query(VulnerabilityHistory).all()]
    assert "SEVERITY_CHANGED" in actions


@patch("app.routers.connectionsRouter.fetch_all_vulns")
def test_vuln_without_cve_id_is_skipped(mock_fetch, client, db_session):
    mock_fetch.return_value = [[{
        "agent": {"id": "001", "name": "host-1"},
        "host": {"os": {}},
        "package": {"name": "curl", "version": "7.81"},
        "vulnerability": {"id": None, "severity": "High", "score": {}},
    }]] # <-- Lista para el lote
    _create_user(db_session)
    conn = _create_connection(db_session)
    res = client.post(f"/wazuh-connections/{conn.id}/sync", headers=_get_headers(client))
    assert res.json()["synced"] == 0
    assert db_session.query(WazuhVulnerability).count() == 0


# NUEVOS TESTS DE PAGINACIÓN Y FILTROS

def test_list_vulns_pagination_and_headers(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)

    # Agregados agent_id, package_name y package_version para cumplir NOT NULL
    for i in range(5):
        v = WazuhVulnerability(
            connection_id=conn.id,
            status="ACTIVE",
            cve_id=f"CVE-2023-000{i}",
            severity="High",
            agent_id="001",
            package_name="test-pkg",
            package_version="1.0"
        )
        db_session.add(v)
    db_session.commit()

    res = client.get("/vulns?skip=0&limit=2", headers=_get_headers(client))
    assert res.status_code == 200
    data = res.json()

    assert len(data) == 2
    assert "x-total-count" in res.headers
    assert res.headers["x-total-count"] == "5"


def test_list_vulns_filters(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)

    v1 = WazuhVulnerability(connection_id=conn.id, status="ACTIVE", cve_id="CVE-2023-1111", severity="Critical", agent_name="ubuntu", agent_id="001", package_name="pkg1", package_version="1.0")
    v2 = WazuhVulnerability(connection_id=conn.id, status="ACTIVE", cve_id="CVE-2023-2222", severity="Low", agent_name="windows", agent_id="002", package_name="pkg2", package_version="2.0")
    db_session.add_all([v1, v2])
    db_session.commit()

    res_sev = client.get("/vulns?severity=Critical", headers=_get_headers(client))
    assert len(res_sev.json()) == 1
    assert res_sev.json()[0]["severity"] == "Critical"

    res_cve = client.get("/vulns?cve_id=111", headers=_get_headers(client))
    assert len(res_cve.json()) == 1
    assert res_cve.json()[0]["cve_id"] == "CVE-2023-1111"

    res_agent = client.get("/vulns?agent_name=win", headers=_get_headers(client))
    assert len(res_agent.json()) == 1
    assert res_agent.json()[0]["agent_name"] == "windows"


def test_list_vulns_history_flag(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)

    v = WazuhVulnerability(connection_id=conn.id, status="ACTIVE", cve_id="CVE-2023-TEST", agent_id="001", package_name="pkg", package_version="1.0")
    db_session.add(v)
    db_session.flush()
    history = VulnerabilityHistory(vulnerability_id=v.id, action="DETECTED", details="Test")
    db_session.add(history)
    db_session.commit()

    res_no_hist = client.get("/vulns", headers=_get_headers(client))
    assert res_no_hist.json()[0]["history"] == []

    res_with_hist = client.get("/vulns?include_history=true", headers=_get_headers(client))
    assert len(res_with_hist.json()[0]["history"]) == 1
    assert res_with_hist.json()[0]["history"][0]["action"] == "DETECTED"


def test_list_vulns_filters_by_package(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)
    db_session.add_all([
        WazuhVulnerability(
            connection_id=conn.id, status="ACTIVE", cve_id="CVE-P1", agent_id="001",
            package_name="openssl", package_version="1.1.1",
        ),
        WazuhVulnerability(
            connection_id=conn.id, status="ACTIVE", cve_id="CVE-P2", agent_id="001",
            package_name="bash", package_version="5.1",
        ),
    ])
    db_session.commit()

    data = client.get("/vulns?package_name=opens", headers=_get_headers(client)).json()
    assert len(data) == 1
    assert data[0]["cve_id"] == "CVE-P1"
    assert data[0]["package_name"] == "openssl"


def test_list_vulns_rejects_inverted_date_range(client, db_session):
    _create_user(db_session)
    res = client.get(
        "/vulns?first_seen_since=2025-01-01T00:00:00&first_seen_until=2024-01-01T00:00:00",
        headers=_get_headers(client),
    )
    assert res.status_code == 422


def test_list_vulns_classification(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)
    db_session.add_all([
        WazuhVulnerability(
            connection_id=conn.id, status="ACTIVE", cve_id="CVE-OLD", agent_id="001",
            package_name="pkg", package_version="1", first_seen=datetime(2024, 1, 1, 12, 0, 0),
        ),
        WazuhVulnerability(
            connection_id=conn.id, status="ACTIVE", cve_id="CVE-NEW", agent_id="001",
            package_name="pkg", package_version="2", first_seen=datetime(2025, 6, 1, 12, 0, 0),
        ),
        WazuhVulnerability(
            connection_id=conn.id, status="RESOLVED", cve_id="CVE-FIXED", agent_id="001",
            package_name="pkg", package_version="3", first_seen=datetime(2024, 2, 1, 12, 0, 0),
        ),
    ])
    db_session.commit()

    headers = _get_headers(client)
    new = client.get("/vulns?classification=new&first_seen_since=2025-01-01T00:00:00", headers=headers).json()
    assert [v["cve_id"] for v in new] == ["CVE-NEW"]

    persistent = client.get("/vulns?classification=persistent&first_seen_since=2025-01-01T00:00:00", headers=headers).json()
    assert [v["cve_id"] for v in persistent] == ["CVE-OLD"]

    resolved = client.get("/vulns?classification=resolved", headers=headers).json()
    assert [v["cve_id"] for v in resolved] == ["CVE-FIXED"]

    # new/persistent requieren la fecha de la medición anterior.
    assert client.get("/vulns?classification=new", headers=headers).status_code == 422


def test_get_evolution_classifies_snapshots(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)
    db_session.add_all([
        # A: existía antes y se resolvió dentro del rango.
        WazuhVulnerability(
            connection_id=conn.id, status="RESOLVED", cve_id="CVE-A", agent_id="001",
            package_name="pkg", package_version="1",
            first_seen=datetime(2024, 1, 1, 0, 0, 0), last_seen=datetime(2025, 3, 1, 0, 0, 0),
        ),
        # B: existía antes y sigue activa.
        WazuhVulnerability(
            connection_id=conn.id, status="ACTIVE", cve_id="CVE-B", agent_id="001",
            package_name="pkg", package_version="2",
            first_seen=datetime(2024, 1, 1, 0, 0, 0), last_seen=datetime(2025, 6, 1, 0, 0, 0),
        ),
        # C: aparece por primera vez dentro del rango.
        WazuhVulnerability(
            connection_id=conn.id, status="ACTIVE", cve_id="CVE-C", agent_id="001",
            package_name="pkg", package_version="3",
            first_seen=datetime(2025, 6, 1, 0, 0, 0), last_seen=datetime(2025, 6, 1, 0, 0, 0),
        ),
    ])
    db_session.commit()

    res = client.get(
        "/vulns/evolution?since=2025-01-01T00:00:00&until=2025-07-01T00:00:00",
        headers=_get_headers(client),
    )
    assert res.status_code == 200
    assert res.json() == {
        "since": "2025-01-01T00:00:00",
        "until": "2025-07-01T00:00:00",
        "new": 1,
        "persistent": 1,
        "resolved": 1,
    }


def test_get_evolution_rejects_inverted_range(client, db_session):
    _create_user(db_session)
    res = client.get(
        "/vulns/evolution?since=2025-07-01T00:00:00&until=2025-01-01T00:00:00",
        headers=_get_headers(client),
    )
    assert res.status_code == 422


def test_list_vulns_includes_agent_status(client, db_session):
    _create_user(db_session)
    conn = _create_connection(db_session)
    agent = WazuhAgent(connection_id=conn.id, name="host-1", status="disconnected")
    db_session.add(agent)
    db_session.add(WazuhVulnerability(
        connection_id=conn.id, status="ACTIVE", cve_id="CVE-STATUS", agent_id="001",
        agent_name="host-1", package_name="pkg", package_version="1",
    ))
    db_session.commit()

    data = client.get("/vulns", headers=_get_headers(client)).json()
    assert len(data) == 1
    assert data[0]["agent_status"] == "disconnected"
