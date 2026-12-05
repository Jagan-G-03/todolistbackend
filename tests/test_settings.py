import pytest
from pydantic import ValidationError

from app.settings import Settings


def test_production_rejects_development_credentials() -> None:
    with pytest.raises(ValidationError):
        Settings(
            app_env="production",
            secret_key="s" * 32,
            admin_password="ChangeMe123!",
        )


def test_production_accepts_configured_secrets() -> None:
    configured = Settings(
        app_env="production",
        secret_key="s" * 32,
        admin_password="a-strong-password",
    )
    assert configured.app_env == "production"
