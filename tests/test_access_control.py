from collections.abc import Generator
from datetime import date

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app.models import Permission, Project, Role, Task, User
from app.security import hash_password


@pytest.fixture()
def client(monkeypatch: pytest.MonkeyPatch) -> Generator[TestClient, None, None]:
    test_engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=test_engine)
    test_session = sessionmaker(bind=test_engine, autoflush=False, expire_on_commit=False)

    def override_get_db() -> Generator[Session, None, None]:
        with test_session() as db:
            yield db

    monkeypatch.setattr("app.main.seed_database", lambda: None)
    app.dependency_overrides[get_db] = override_get_db
    with test_session() as db:
        dashboard_permission = Permission(key="dashboard:view", label="View dashboard")
        task_permission = Permission(key="tasks:read", label="View tasks")
        project_permission = Permission(key="projects:read", label="View projects")
        admin_role = Role(name="Admin", is_admin=True, permissions=[dashboard_permission, task_permission])
        user_role = Role(name="Member", permissions=[dashboard_permission, task_permission, project_permission])
        restricted_role = Role(name="Restricted")
        db.add_all([admin_role, user_role, restricted_role])
        db.flush()
        admin = User(
            email="admin@example.test",
            username="admin",
            password_hash=hash_password("admin-password"),
            role_id=admin_role.id,
        )
        member = User(
            email="member@example.test",
            username="member",
            password_hash=hash_password("member-password"),
            role_id=user_role.id,
        )
        other = User(
            email="other@example.test",
            username="other",
            password_hash=hash_password("other-password"),
            role_id=user_role.id,
        )
        restricted = User(
            email="restricted@example.test",
            username="restricted",
            password_hash=hash_password("restricted-password"),
            role_id=restricted_role.id,
        )
        db.add_all([admin, member, other, restricted])
        db.flush()
        project = Project(name="Member project", owner_id=member.id)
        db.add(project)
        db.flush()
        db.add_all(
            [
                Task(
                    project_id=project.id,
                    name="Member task",
                    start_date=date(2026, 1, 1),
                    end_date=date(2026, 1, 2),
                    responsibility_id=member.id,
                    created_by_id=member.id,
                    estimated_hours=2,
                    status="To do",
                ),
                Task(
                    project_id=project.id,
                    name="Other task",
                    start_date=date(2026, 1, 1),
                    end_date=date(2026, 1, 2),
                    responsibility_id=other.id,
                    created_by_id=admin.id,
                    estimated_hours=1,
                    status="To do",
                ),
            ]
        )
        db.commit()
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
    Base.metadata.drop_all(bind=test_engine)
    test_engine.dispose()


def access_token(client: TestClient, login: str, password: str) -> str:
    response = client.post("/auth/login", json={"login": login, "password": password})
    assert response.status_code == 200
    return response.json()["access_token"]


def test_login_accepts_email_and_username(client: TestClient) -> None:
    assert access_token(client, "member@example.test", "member-password")
    assert access_token(client, "member", "member-password")


def test_users_only_see_tasks_assigned_to_them(client: TestClient) -> None:
    member_token = access_token(client, "member", "member-password")
    response = client.get("/tasks", headers={"Authorization": f"Bearer {member_token}"})
    assert response.status_code == 200
    assert [task["name"] for task in response.json()] == ["Member task"]

    hidden = client.get("/tasks/2", headers={"Authorization": f"Bearer {member_token}"})
    assert hidden.status_code == 404


def test_admin_can_view_all_tasks_and_users(client: TestClient) -> None:
    admin_token = access_token(client, "admin@example.test", "admin-password")
    headers = {"Authorization": f"Bearer {admin_token}"}
    assert len(client.get("/tasks", headers=headers).json()) == 2
    assert len(client.get("/users", headers=headers).json()) == 4


def test_permissions_are_enforced_by_api_not_only_by_menus(client: TestClient) -> None:
    restricted_token = access_token(client, "restricted", "restricted-password")
    headers = {"Authorization": f"Bearer {restricted_token}"}
    assert client.get("/menus", headers=headers).json() == {"main": [], "administration": []}
    assert client.get("/tasks", headers=headers).status_code == 403
    assert client.get("/dashboard", headers=headers).status_code == 403


def test_user_can_change_own_login_credentials(client: TestClient) -> None:
    token = access_token(client, "member", "member-password")
    response = client.patch(
        "/auth/me",
        headers={"Authorization": f"Bearer {token}"},
        json={"username": "member-new", "password": "new-member-password"},
    )
    assert response.status_code == 200
    assert access_token(client, "member-new", "new-member-password")


def test_project_creation_sets_schedule_status_and_invited_teammates(client: TestClient) -> None:
    admin_token = access_token(client, "admin", "admin-password")
    headers = {"Authorization": f"Bearer {admin_token}"}
    available_teammates = client.get("/project-teammates", headers=headers)
    assert available_teammates.status_code == 200
    assert {item["username"] for item in available_teammates.json()} == {
        "member",
        "other",
        "restricted",
    }

    response = client.post(
        "/projects",
        headers=headers,
        json={
            "name": "Shared project",
            "description": "Work with the team",
            "start_date": "2026-03-01",
            "target_date": "2026-03-31",
            "status": "Planned",
            "member_ids": [2],
        },
    )
    assert response.status_code == 201
    assert response.json()["start_date"] == "2026-03-01"
    assert response.json()["target_date"] == "2026-03-31"
    assert response.json()["status"] == "Planned"
    assert response.json()["members"] == [{"id": 2, "username": "member"}]

    member_token = access_token(client, "member", "member-password")
    projects = client.get("/projects", headers={"Authorization": f"Bearer {member_token}"}).json()
    assert any(project["name"] == "Shared project" for project in projects)


def test_project_rejects_invalid_schedule_or_inactive_teammate(client: TestClient) -> None:
    admin_token = access_token(client, "admin", "admin-password")
    headers = {"Authorization": f"Bearer {admin_token}"}
    payload = {
        "name": "Invalid project",
        "start_date": "2026-03-02",
        "target_date": "2026-03-01",
    }
    assert client.post("/projects", headers=headers, json=payload).status_code == 422

    payload["target_date"] = "2026-03-31"
    payload["member_ids"] = [999]
    assert client.post("/projects", headers=headers, json=payload).status_code == 422
