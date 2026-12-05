from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from fastapi.testclient import TestClient

import app.database as database
import app.main as main
from app.database import Base
from app.models import Permission, Role, User
from app.security import verify_password
from app.settings import settings


def test_startup_creates_configured_admin_and_preserves_user_role_edits(monkeypatch) -> None:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    monkeypatch.setattr(main, "engine", engine)
    test_sessions = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(main, "SessionLocal", test_sessions)
    monkeypatch.setattr(database, "SessionLocal", test_sessions)

    main.seed_database()
    with main.SessionLocal() as db:
        admin = db.scalar(select(User).where(User.email == str(settings.admin_email).lower()))
        assert admin is not None
        assert admin.username == settings.admin_username.lower()
        assert verify_password(settings.admin_password, admin.password_hash)
        assert admin.role.is_admin
        user_role = db.scalar(select(Role).where(Role.name == "User"))
        assert user_role is not None

    with TestClient(main.app) as client:
        response = client.post(
            "/auth/login",
            json={"login": settings.admin_username, "password": settings.admin_password},
        )
        assert response.status_code == 200
        assert response.json()["access_token"]

    with main.SessionLocal() as db:
        user_role = db.scalar(select(Role).where(Role.name == "User"))
        assert user_role is not None
        user_role.permissions = [permission for permission in user_role.permissions if permission.key != "tasks:read"]
        db.commit()

    main.seed_database()
    with main.SessionLocal() as db:
        user_role = db.scalar(select(Role).where(Role.name == "User"))
        assert user_role is not None
        assert "tasks:read" not in {permission.key for permission in user_role.permissions}
        assert db.scalar(select(Permission).where(Permission.key == "tasks:read")) is not None

    engine.dispose()
