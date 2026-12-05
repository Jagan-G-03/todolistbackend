from pydantic import EmailStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=("../.env", ".env"), env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    database_url: str = "postgresql+psycopg://workhub:workhub@localhost:5432/workhub"
    secret_key: str = "hwPDM9L2Izb33TSximzL8Qtz4lvPbIjpegzNQH7ZQdc"
    access_token_minutes: int = 60
    admin_email: EmailStr = "jagan@gmail.com"
    admin_username: str = "jagan"
    admin_password: str = "jagan@123"
    cors_origins: str = "http://localhost:5173"

    @model_validator(mode="after")
    def require_deployment_secrets(self) -> "Settings":
        if self.app_env.lower() in {"production", "prod"}:
            if self.secret_key == "development-only-change-this-secret-key":
                raise ValueError("Set SECRET_KEY to a strong random value in production.")
            if len(self.secret_key) < 32:
                raise ValueError("SECRET_KEY must be at least 32 characters in production.")
            if self.admin_password == "jagan@123" or len(self.admin_password) < 12:
                raise ValueError("Set a non-default ADMIN_PASSWORD of at least 12 characters in production.")
        return self


settings = Settings()
