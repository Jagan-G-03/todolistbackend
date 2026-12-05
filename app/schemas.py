from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, model_validator


class LoginInput(BaseModel):
    login: str
    password: str


class TokenOutput(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserCreate(BaseModel):
    email: EmailStr
    username: str = Field(min_length=2, max_length=80)
    password: str = Field(min_length=8, max_length=128)
    role_id: int | None = None


class UserUpdate(BaseModel):
    email: EmailStr | None = None
    username: str | None = Field(default=None, min_length=2, max_length=80)
    password: str | None = Field(default=None, min_length=8, max_length=128)
    role_id: int | None = None
    active: bool | None = None


class UserOutput(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    username: str
    active: bool
    role_id: int
    created_at: datetime


class RoleCreate(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    permission_keys: list[str] = Field(default_factory=list)


class RolePermissionsUpdate(BaseModel):
    permission_keys: list[str] = Field(default_factory=list)


class RoleOutput(BaseModel):
    id: int
    name: str
    is_admin: bool
    permission_keys: list[str]


class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    description: str = ""
    start_date: date
    target_date: date
    status: Literal["Planned", "Active", "On hold", "Completed"] = "Active"
    member_ids: list[int] = Field(default_factory=list)

    @model_validator(mode="after")
    def dates_are_ordered(self) -> "ProjectCreate":
        if self.target_date < self.start_date:
            raise ValueError("Target date must be on or after start date.")
        return self


class ProjectOutput(BaseModel):
    id: int
    name: str
    description: str
    start_date: date | None
    target_date: date | None
    status: str
    owner_id: int
    created_at: datetime


class TaskCreate(BaseModel):
    project_id: int
    name: str = Field(min_length=2, max_length=180)
    start_date: date
    end_date: date
    responsibility_id: int
    estimated_hours: float = Field(ge=0)
    status: str = "To do"

    @model_validator(mode="after")
    def dates_are_ordered(self) -> "TaskCreate":
        if self.end_date < self.start_date:
            raise ValueError("End date must be on or after start date.")
        return self


class TaskUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=180)
    start_date: date | None = None
    end_date: date | None = None
    responsibility_id: int | None = None
    estimated_hours: float | None = Field(default=None, ge=0)
    status: str | None = None


class TaskOutput(BaseModel):
    id: int
    project_id: int
    name: str
    start_date: date
    end_date: date
    responsibility_id: int
    responsibility_username: str
    estimated_hours: float
    status: str
    created_at: datetime


class CommentCreate(BaseModel):
    content: str = Field(min_length=1, max_length=5000)


class TimeLogCreate(BaseModel):
    hours: float = Field(gt=0, le=24)
    note: str = Field(default="", max_length=500)


class SettingUpdate(BaseModel):
    value: str = Field(max_length=4000)
