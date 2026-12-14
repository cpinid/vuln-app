from types import SimpleNamespace

import pytest
from sqlalchemy.orm import sessionmaker

from app.main import app
from app.models import (
    WazuhAgent,
    WazuhGroup,
    TimelineCacheRecord,
    VulnerabilityHistory,
    WazuhConnection,
    WazuhVulnerability,
)
from app.routers import timelineCacheRouter
from app.services.authService import get_current_user
from app.services.cryptoService import encrypt


ADMIN = SimpleNamespace(id=1, role="admin")


@pytest.fixture(autouse=True)
def reset_jobs():
    timelineCacheRouter._jobs.clear()
    yield
    timelineCacheRouter._jobs.clear()
    app.dependency_overrides.pop(get_current_user, None)


def _as(user):
    app.dependency_overrides[get_current_user] = lambda: user


def _connection(db, name="conn", is_active=False):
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


def _vuln(db, conn, cve="CVE-2023-0001", agent="agent-1", package="pkg", version="1.0"):
    vuln = WazuhVulnerability(
        connection_id=conn.id,
        status="ACTIVE",
        agent_id="001",
        agent_name=agent,
        package_name=package,
        package_version=version,
        cve_id=cve,
    )
    db.add(vuln)
    db.commit()
    db.refresh(vuln)
    return vuln


def _testsession(db):
    return sessionmaker(autocommit=False, autoflush=False, bind=db.get_bind())


# --- refresh -------------------------------------------------------------

def test_refresh_requires_admin(client, db_session):
    conn = _connection(db_session)
    _as(SimpleNamespace(id=2, role="user"))
    assert client.post(f"/timeline/cache/{conn.id}/refresh").status_code == 403


def test_refresh_returns_404_for_unknown_connection(client, db_session):
    _as(ADMIN)
    assert client.post("/timeline/cache/999/refresh").status_code == 404


def test_refresh_starts_job_and_reports_running(client, db_session, monkeypatch):
    conn = _connection(db_session)
    _vuln(db_session, conn)
    task = SimpleNamespace(calls=[])

    def fake_copy(connection_id):
        task.calls.append(connection_id)

    monkeypatch.setattr(timelineCacheRouter, "_copy_missing_records", fake_copy)
    _as(ADMIN)

    res = client.post(f"/timeline/cache/{conn.id}/refresh")
    assert res.status_code == 202
    assert res.json() == {"status": "started", "total": 1, "copied": 0}
    assert task.calls == [conn.id]

    # Un segundo refresh mientras corre no lanza otra tarea.
    res_running = client.post(f"/timeline/cache/{conn.id}/refresh")
    assert res_running.json()["status"] == "running"
    assert task.calls == [conn.id]


# --- status --------------------------------------------------------------

def test_status_without_job_uses_database_counts(client, db_session):
    conn = _connection(db_session)
    _vuln(db_session, conn)
    _as(ADMIN)

    data = client.get(f"/timeline/cache/{conn.id}/status").json()
    assert data == {
        "running": False,
        "total": 1,
        "copied": 0,
        "ready": False,
        "error": None,
    }


def test_status_with_finished_job(client, db_session):
    conn = _connection(db_session)
    timelineCacheRouter._jobs[conn.id] = {
        "running": False, "total": 3, "copied": 3, "error": None,
    }
    _as(ADMIN)

    data = client.get(f"/timeline/cache/{conn.id}/status").json()
    assert data["ready"] is True
    assert data["copied"] == 3


# --- records -------------------------------------------------------------

def test_records_returns_404_for_unknown_connection(client, db_session):
    _as(ADMIN)
    assert client.get("/timeline/cache/999/records").status_code == 404


def test_records_without_groups_returns_empty(client, db_session):
    conn = _connection(db_session)
    _vuln(db_session, conn)
    _as(SimpleNamespace(id=99, role="user"))

    data = client.get(f"/timeline/cache/{conn.id}/records").json()
    assert data == {"items": [], "total": 0, "skip": 0, "limit": 500, "source": "database", "sync_at": None}


def test_records_reads_from_database_and_paginates(client, db_session):
    conn = _connection(db_session)
    first = _vuln(db_session, conn, cve="CVE-1", agent="a1", version="1")
    _vuln(db_session, conn, cve="CVE-2", agent="a2", version="2")
    db_session.add(VulnerabilityHistory(vulnerability_id=first.id, action="DETECTED", details="x"))
    db_session.commit()
    _as(ADMIN)

    page = client.get(f"/timeline/cache/{conn.id}/records?skip=0&limit=1").json()
    assert page["source"] == "database"
    assert page["total"] == 2
    assert len(page["items"]) == 1
    assert page["items"][0]["id"] == first.id
    assert page["items"][0]["history"][0]["action"] == "DETECTED"

    second_page = client.get(f"/timeline/cache/{conn.id}/records?skip=1&limit=1").json()
    assert len(second_page["items"]) == 1
    assert second_page["items"][0]["id"] != first.id


def test_records_reads_from_cache_when_complete(client, db_session):
    conn = _connection(db_session)
    vuln = _vuln(db_session, conn)
    db_session.add(TimelineCacheRecord(
        connection_id=conn.id,
        vulnerability_id=vuln.id,
        agent_name=vuln.agent_name,
        cve_id=vuln.cve_id,
        status=vuln.status,
        first_seen=vuln.first_seen,
        payload={"id": vuln.id, "cve_id": vuln.cve_id, "cached": True},
    ))
    db_session.commit()
    _as(ADMIN)

    data = client.get(f"/timeline/cache/{conn.id}/records").json()
    assert data["source"] == "timeline_cache"
    assert data["items"] == [{"id": vuln.id, "cve_id": vuln.cve_id, "cached": True}]


# --- options -------------------------------------------------------------

def test_options_returns_agents_and_cves(client, db_session):
    conn = _connection(db_session)
    _vuln(db_session, conn, cve="CVE-B", agent="beta")
    _vuln(db_session, conn, cve="CVE-A", agent="alpha")
    _vuln(db_session, conn, cve="CVE-A", agent="alpha", version="2")
    _as(ADMIN)

    data = client.get(f"/timeline/cache/{conn.id}/options").json()
    assert data == {"agents": ["alpha", "beta"], "vulnerabilities": ["CVE-A", "CVE-B"], "groups": [], "severities": []}


def test_options_without_groups_returns_empty(client, db_session):
    conn = _connection(db_session)
    _vuln(db_session, conn)
    _as(SimpleNamespace(id=99, role="user"))

    data = client.get(f"/timeline/cache/{conn.id}/options").json()
    assert data == {"agents": [], "vulnerabilities": [], "groups": [], "severities": []}


def test_records_can_be_filtered_by_group_in_database(client, db_session):
    conn = _connection(db_session)
    group = WazuhGroup(connection_id=conn.id, group_name="infra", agent_count=1, deleted=False)
    db_session.add(group)
    db_session.flush()
    agent = WazuhAgent(connection_id=conn.id, name="server-1", status="active")
    agent.groups = [group]
    db_session.add(agent)
    selected = _vuln(db_session, conn, cve="CVE-INFRA", agent="server-1")
    _vuln(db_session, conn, cve="CVE-OTHER", agent="server-2")
    db_session.commit()
    _as(ADMIN)

    data = client.get(f"/timeline/cache/{conn.id}/records?group_ids={group.id}").json()
    assert data["total"] == 1
    assert [item["id"] for item in data["items"]] == [selected.id]

    options = client.get(f"/timeline/cache/{conn.id}/options").json()
    assert options["groups"] == [{"id": group.id, "name": "infra"}]


def test_records_can_be_filtered_by_severity_in_database(client, db_session):
    conn = _connection(db_session)
    high = _vuln(db_session, conn, cve="CVE-HIGH")
    high.severity = "High"
    critical = _vuln(db_session, conn, cve="CVE-CRITICAL", version="2")
    critical.severity = "Critical"
    db_session.commit()
    _as(ADMIN)

    data = client.get(f"/timeline/cache/{conn.id}/records?severities=High").json()
    assert data["total"] == 1
    assert [item["id"] for item in data["items"]] == [high.id]
    assert client.get(f"/timeline/cache/{conn.id}/options").json()["severities"] == ["Critical", "High"]


# --- copia en segundo plano ---------------------------------------------

def test_copy_missing_records_builds_cache_without_indexer(db_session, monkeypatch):
    conn = _connection(db_session, is_active=False)
    _vuln(db_session, conn)
    db_session.commit()
    monkeypatch.setattr(timelineCacheRouter, "SessionLocal", _testsession(db_session))

    timelineCacheRouter._copy_missing_records(conn.id)

    db_session.expire_all()
    cached = db_session.query(TimelineCacheRecord).all()
    assert len(cached) == 1
    assert cached[0].payload["cve_id"] == "CVE-2023-0001"
    assert timelineCacheRouter._jobs[conn.id]["running"] is False
    assert timelineCacheRouter._jobs[conn.id]["copied"] == 1


def test_copy_missing_records_survives_indexer_error(db_session, monkeypatch):
    conn = _connection(db_session, is_active=True)
    _vuln(db_session, conn)
    db_session.commit()
    monkeypatch.setattr(timelineCacheRouter, "SessionLocal", _testsession(db_session))
    monkeypatch.setattr(timelineCacheRouter, "verify_domain", lambda *args, **kwargs: None)

    import requests as requests_module

    def boom(*args, **kwargs):
        raise requests_module.RequestException("sin indexer")

    monkeypatch.setattr(timelineCacheRouter.requests, "get", boom)

    timelineCacheRouter._copy_missing_records(conn.id)

    db_session.expire_all()
    assert db_session.query(TimelineCacheRecord).count() == 1
    assert timelineCacheRouter._jobs[conn.id]["running"] is False
