from collections.abc import AsyncIterator
from collections import Counter
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import Base, SessionLocal, engine, get_db
from app.models import (
    AuditLog,
    Permission,
    Project,
    Role,
    SystemSetting,
    Task,
    TaskComment,
    TaskHistory,
    TaskTimeLog,
    User,
)
from app.schemas import (
    CommentCreate,
    LoginInput,
    ProjectCreate,
    RoleCreate,
    RolePermissionsUpdate,
    SettingUpdate,
    TaskCreate,
    TaskUpdate,
    TimeLogCreate,
    TokenOutput,
    UserCreate,
    UserUpdate,
)
from app.security import create_access_token, decode_access_token, hash_password, verify_password
from app.settings import settings


PERMISSION_LABELS = {
    "dashboard:view": "View dashboard",
    "projects:read": "View projects",
    "projects:manage": "Manage projects",
    "tasks:read": "View tasks",
    "tasks:manage": "Manage tasks",
    "reports:read": "View reports",
    "users:read": "View users",
    "users:manage": "Manage users",
    "roles:manage": "Manage roles and permissions",
    "settings:manage": "Manage system settings",
    "audit:read": "View audit logs",
}

@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    seed_database()
    yield


app = FastAPI(title="WorkHub API", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in settings.cors_origins.split(",") if origin.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

bearer = HTTPBearer(auto_error=False)
DbSession = Annotated[Session, Depends(get_db)]


def write_audit(
    db: Session, actor_id: int | None, action: str, entity: str, entity_id: int | str = ""
) -> None:
    db.add(AuditLog(actor_id=actor_id, action=action, entity=entity, entity_id=str(entity_id)))


def seed_database() -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        for key, label in PERMISSION_LABELS.items():
            if db.scalar(select(Permission).where(Permission.key == key)) is None:
                db.add(Permission(key=key, label=label))
        db.flush()

        admin_role = db.scalar(select(Role).where(Role.name == "Admin"))
        if admin_role is None:
            admin_role = Role(name="Admin", is_admin=True)
            db.add(admin_role)
        admin_role.is_admin = True
        admin_role.permissions = list(db.scalars(select(Permission)).all())

        user_role = db.scalar(select(Role).where(Role.name == "User"))
        create_user_role = user_role is None
        if user_role is None:
            user_role = Role(name="User", is_admin=False)
            db.add(user_role)
            db.flush()
        if create_user_role:
            user_role.permissions = [
                permission
                for permission in db.scalars(select(Permission)).all()
                if permission.key in {"dashboard:view", "projects:read", "tasks:read", "reports:read"}
            ]
        db.flush()

        admin = db.scalar(select(User).where(User.email == str(settings.admin_email).lower()))
        if admin is None:
            admin = User(
                email=str(settings.admin_email).lower(),
                username=settings.admin_username.strip().lower(),
                password_hash=hash_password(settings.admin_password),
                role_id=admin_role.id,
            )
            db.add(admin)
            db.flush()
            write_audit(db, admin.id, "default_admin_created", "user", admin.id)
        else:
            admin.role_id = admin_role.id
        db.commit()


def current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
    db: DbSession,
) -> User:
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    user_id = decode_access_token(credentials.credentials)
    user = db.get(User, user_id) if user_id is not None else None
    if user is None or not user.active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or inactive account.")
    return user


CurrentUser = Annotated[User, Depends(current_user)]


def has_permission(user: User, permission_key: str) -> bool:
    if user.role.is_admin:
        return True
    granted = {item.key for item in user.role.permissions}
    if permission_key.endswith(":read"):
        return permission_key in granted or permission_key.replace(":read", ":manage") in granted
    return permission_key in granted


def require_permission(user: User, permission_key: str) -> None:
    if not has_permission(user, permission_key):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="You do not have permission to perform this action.")


def safe_commit(db: Session) -> None:
    try:
        db.commit()
    except IntegrityError as error:
        db.rollback()
        raise HTTPException(status_code=409, detail="A record with the same unique value already exists.") from error


def _project_members(member_ids: list[int], db: Session) -> list[User]:
    ids = set(member_ids)
    if not ids:
        return []
    members = list(
        db.scalars(select(User).where(User.id.in_(ids), User.active.is_(True))).all()
    )
    if len(members) != len(ids):
        raise HTTPException(status_code=422, detail="One or more selected teammates are unavailable.")
    return members


def task_output(task: Task) -> dict:
    return {
        "id": task.id,
        "project_id": task.project_id,
        "name": task.name,
        "start_date": task.start_date,
        "end_date": task.end_date,
        "responsibility_id": task.responsibility_id,
        "responsibility_username": task.responsibility.username,
        "estimated_hours": task.estimated_hours,
        "status": task.status,
        "created_at": task.created_at,
    }


def get_task_for_user(db: Session, task_id: int, user: User) -> Task:
    require_permission(user, "tasks:read")
    task = db.get(Task, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="Task not found.")
    if not user.role.is_admin and task.responsibility_id != user.id:
        raise HTTPException(status_code=404, detail="Task not found.")
    return task


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/auth/login", response_model=TokenOutput)
def login(payload: LoginInput, db: DbSession) -> dict[str, str]:
    login_value = payload.login.strip()
    user = db.scalar(
        select(User).where(
            or_(func.lower(User.email) == login_value.lower(), func.lower(User.username) == login_value.lower())
        )
    )
    if user is None or not user.active or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Incorrect username/email or password.")
    return {"access_token": create_access_token(user.id), "token_type": "bearer"}


@app.get("/auth/me")
def profile(user: CurrentUser) -> dict:
    return {
        "id": user.id,
        "email": user.email,
        "username": user.username,
        "active": user.active,
        "role": user.role.name,
        "is_admin": user.role.is_admin,
        "permissions": [permission.key for permission in user.role.permissions],
    }


@app.patch("/auth/me")
def update_profile(payload: UserUpdate, user: CurrentUser, db: DbSession) -> dict:
    changes = payload.model_dump(exclude_unset=True, exclude_none=True, exclude={"role_id", "active"})
    for key, value in changes.items():
        if key == "password":
            user.password_hash = hash_password(value)
        elif key == "email":
            user.email = str(value).lower()
        elif key == "username":
            user.username = value.strip().lower()
        else:
            setattr(user, key, value)
    write_audit(db, user.id, "profile_updated", "user", user.id)
    safe_commit(db)
    return {"id": user.id, "email": user.email, "username": user.username}


@app.get("/menus")
def menus(user: CurrentUser) -> dict:
    menu_permissions = {
        "Dashboard": "dashboard:view",
        "Projects": "projects:read",
        "Tasks": "tasks:read",
        "Reports": "reports:read",
        "Users": "users:read",
        "Roles & Permissions": "roles:manage",
        "System Settings": "settings:manage",
        "Audit Logs": "audit:read",
    }
    permitted = {name for name, key in menu_permissions.items() if has_permission(user, key)}
    return {
        "main": [name for name in ("Dashboard", "Projects", "Tasks", "Reports") if name in permitted],
        "administration": [
            name for name in ("Users", "Roles & Permissions", "System Settings", "Audit Logs") if name in permitted
        ],
    }


@app.get("/dashboard")
def dashboard(user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "dashboard:view")
    tasks_query = select(Task)
    projects_query = select(Project)
    if not user.role.is_admin:
        tasks_query = tasks_query.where(Task.responsibility_id == user.id)
        projects_query = projects_query.where(
            or_(Project.owner_id == user.id, Project.members.any(User.id == user.id))
        )
    tasks = list(db.scalars(tasks_query).all())
    projects = list(db.scalars(projects_query).all())
    return {
        "project_count": len(projects),
        "task_count": len(tasks),
        "completed_count": sum(task.status.lower() == "done" for task in tasks),
        "open_count": sum(task.status.lower() != "done" for task in tasks),
        "tasks": [task_output(task) for task in tasks[:8]],
    }


@app.get("/users")
def list_users(user: CurrentUser, db: DbSession) -> list[dict]:
    require_permission(user, "users:read")
    users = db.scalars(select(User).order_by(User.created_at.desc())).all()
    return [
        {
            "id": item.id,
            "email": item.email,
            "username": item.username,
            "active": item.active,
            "role_id": item.role_id,
            "role": item.role.name,
            "created_at": item.created_at,
        }
        for item in users
    ]


@app.post("/users", status_code=201)
def create_user(payload: UserCreate, user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "users:manage")
    role = db.get(Role, payload.role_id) if payload.role_id is not None else db.scalar(select(Role).where(Role.name == "User"))
    if role is None:
        raise HTTPException(status_code=422, detail="Selected role does not exist.")
    created = User(
        email=str(payload.email).lower(),
        username=payload.username.strip().lower(),
        password_hash=hash_password(payload.password),
        role_id=role.id,
    )
    db.add(created)
    db.flush()
    write_audit(db, user.id, "user_created", "user", created.id)
    safe_commit(db)
    return {"id": created.id, "email": created.email, "username": created.username, "role": role.name}


@app.patch("/users/{user_id}")
def update_user(user_id: int, payload: UserUpdate, user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "users:manage")
    target = db.get(User, user_id)
    if target is None:
        raise HTTPException(status_code=404, detail="User not found.")
    changes = payload.model_dump(exclude_unset=True, exclude_none=True)
    if "password" in changes:
        target.password_hash = hash_password(changes.pop("password"))
    if "email" in changes:
        changes["email"] = str(changes["email"]).lower()
    if "username" in changes:
        changes["username"] = changes["username"].strip().lower()
    if "role_id" in changes and db.get(Role, changes["role_id"]) is None:
        raise HTTPException(status_code=422, detail="Selected role does not exist.")
    for key, value in changes.items():
        setattr(target, key, value)
    write_audit(db, user.id, "user_updated", "user", target.id)
    safe_commit(db)
    return {"id": target.id, "email": target.email, "username": target.username, "role_id": target.role_id}


@app.get("/roles")
def list_roles(user: CurrentUser, db: DbSession) -> list[dict]:
    require_permission(user, "roles:manage")
    roles = db.scalars(select(Role).order_by(Role.name)).all()
    return [
        {
            "id": role.id,
            "name": role.name,
            "is_admin": role.is_admin,
            "permission_keys": [permission.key for permission in role.permissions],
        }
        for role in roles
    ]


@app.get("/permissions")
def list_permissions(user: CurrentUser, db: DbSession) -> list[dict]:
    require_permission(user, "roles:manage")
    return [
        {"key": permission.key, "label": permission.label}
        for permission in db.scalars(select(Permission).order_by(Permission.key)).all()
    ]


@app.post("/roles", status_code=201)
def create_role(payload: RoleCreate, user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "roles:manage")
    if db.scalar(select(Role).where(func.lower(Role.name) == payload.name.lower())) is not None:
        raise HTTPException(status_code=409, detail="A role with that name already exists.")
    permissions = list(db.scalars(select(Permission).where(Permission.key.in_(payload.permission_keys))).all())
    if len(permissions) != len(set(payload.permission_keys)):
        raise HTTPException(status_code=422, detail="One or more permission keys are invalid.")
    role = Role(name=payload.name.strip(), permissions=permissions)
    db.add(role)
    db.flush()
    write_audit(db, user.id, "role_created", "role", role.id)
    safe_commit(db)
    return {"id": role.id, "name": role.name, "permission_keys": [item.key for item in role.permissions]}


@app.put("/roles/{role_id}/permissions")
def update_role_permissions(role_id: int, payload: RolePermissionsUpdate, user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "roles:manage")
    role = db.get(Role, role_id)
    if role is None:
        raise HTTPException(status_code=404, detail="Role not found.")
    if role.is_admin:
        raise HTTPException(status_code=400, detail="Administrator permissions cannot be reduced.")
    permissions = list(db.scalars(select(Permission).where(Permission.key.in_(payload.permission_keys))).all())
    if len(permissions) != len(set(payload.permission_keys)):
        raise HTTPException(status_code=422, detail="One or more permission keys are invalid.")
    role.permissions = permissions
    write_audit(db, user.id, "role_permissions_updated", "role", role.id)
    safe_commit(db)
    return {"id": role.id, "name": role.name, "permission_keys": [item.key for item in role.permissions]}


@app.get("/projects")
def list_projects(user: CurrentUser, db: DbSession) -> list[dict]:
    require_permission(user, "projects:read")
    query = select(Project).order_by(Project.created_at.desc())
    if not user.role.is_admin:
        query = query.where(or_(Project.owner_id == user.id, Project.members.any(User.id == user.id)))
    projects = db.scalars(query).all()
    return [
        {
            "id": project.id,
            "name": project.name,
            "description": project.description,
            "start_date": project.start_date,
            "target_date": project.target_date,
            "status": project.status,
            "owner_id": project.owner_id,
            "owner": project.owner.username,
            "members": [{"id": member.id, "username": member.username} for member in project.members],
            "created_at": project.created_at,
        }
        for project in projects
    ]


@app.get("/project-teammates")
def list_project_teammates(user: CurrentUser, db: DbSession) -> list[dict]:
    require_permission(user, "projects:manage")
    users = db.scalars(
        select(User).where(User.active.is_(True), User.id != user.id).order_by(User.username)
    ).all()
    return [{"id": teammate.id, "username": teammate.username} for teammate in users]


@app.post("/projects", status_code=201)
def create_project(payload: ProjectCreate, user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "projects:manage")
    members = _project_members(payload.member_ids, db)
    project = Project(
        name=payload.name.strip(),
        description=payload.description.strip(),
        start_date=payload.start_date,
        target_date=payload.target_date,
        status=payload.status,
        owner_id=user.id,
        members=members,
    )
    db.add(project)
    db.flush()
    write_audit(db, user.id, "project_created", "project", project.id)
    safe_commit(db)
    return {
        "id": project.id,
        "name": project.name,
        "description": project.description,
        "start_date": project.start_date,
        "target_date": project.target_date,
        "status": project.status,
        "owner_id": project.owner_id,
        "members": [{"id": member.id, "username": member.username} for member in project.members],
    }


@app.patch("/projects/{project_id}")
def update_project(project_id: int, payload: ProjectCreate, user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "projects:manage")
    project = db.get(Project, project_id)
    if project is None or (not user.role.is_admin and project.owner_id != user.id):
        raise HTTPException(status_code=404, detail="Project not found.")
    project.members = _project_members(payload.member_ids, db)
    project.name = payload.name.strip()
    project.description = payload.description.strip()
    project.start_date = payload.start_date
    project.target_date = payload.target_date
    project.status = payload.status
    write_audit(db, user.id, "project_updated", "project", project.id)
    safe_commit(db)
    return {
        "id": project.id,
        "name": project.name,
        "description": project.description,
        "start_date": project.start_date,
        "target_date": project.target_date,
        "status": project.status,
        "members": [{"id": member.id, "username": member.username} for member in project.members],
    }


@app.get("/tasks")
def list_tasks(user: CurrentUser, db: DbSession, project_id: int | None = None) -> list[dict]:
    require_permission(user, "tasks:read")
    query = select(Task).order_by(Task.created_at.desc())
    if not user.role.is_admin:
        query = query.where(Task.responsibility_id == user.id)
    if project_id is not None:
        query = query.where(Task.project_id == project_id)
    return [task_output(task) for task in db.scalars(query).all()]


@app.post("/tasks", status_code=201)
def create_task(payload: TaskCreate, user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "tasks:manage")
    project = db.get(Project, payload.project_id)
    if project is None or (not user.role.is_admin and project.owner_id != user.id):
        raise HTTPException(status_code=404, detail="Project not found.")
    if not user.role.is_admin and payload.responsibility_id != user.id:
        raise HTTPException(status_code=403, detail="Users can assign tasks only to themselves.")
    if db.get(User, payload.responsibility_id) is None:
        raise HTTPException(status_code=422, detail="Responsible user does not exist.")
    task = Task(**payload.model_dump(), created_by_id=user.id)
    db.add(task)
    db.flush()
    db.add(TaskHistory(task_id=task.id, actor_id=user.id, action="Task created", details=task.name))
    write_audit(db, user.id, "task_created", "task", task.id)
    safe_commit(db)
    return task_output(task)


@app.patch("/tasks/{task_id}")
def update_task(task_id: int, payload: TaskUpdate, user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "tasks:manage")
    task = get_task_for_user(db, task_id, user)
    changes = payload.model_dump(exclude_unset=True)
    if "responsibility_id" in changes and db.get(User, changes["responsibility_id"]) is None:
        raise HTTPException(status_code=422, detail="Responsible user does not exist.")
    if not user.role.is_admin and changes.get("responsibility_id", user.id) != user.id:
        raise HTTPException(status_code=403, detail="Users can assign tasks only to themselves.")
    new_start = changes.get("start_date", task.start_date)
    new_end = changes.get("end_date", task.end_date)
    if new_end < new_start:
        raise HTTPException(status_code=422, detail="End date must be on or after start date.")
    details = []
    for key, value in changes.items():
        previous = getattr(task, key)
        if previous != value:
            details.append(f"{key}: {previous} → {value}")
            setattr(task, key, value)
    if details:
        db.add(TaskHistory(task_id=task.id, actor_id=user.id, action="Task updated", details="; ".join(details)))
        write_audit(db, user.id, "task_updated", "task", task.id)
    safe_commit(db)
    return task_output(task)


@app.get("/tasks/{task_id}")
def task_details(task_id: int, user: CurrentUser, db: DbSession) -> dict:
    return task_output(get_task_for_user(db, task_id, user))


@app.get("/tasks/{task_id}/comments")
def list_comments(task_id: int, user: CurrentUser, db: DbSession) -> list[dict]:
    get_task_for_user(db, task_id, user)
    comments = db.scalars(select(TaskComment).where(TaskComment.task_id == task_id).order_by(TaskComment.created_at)).all()
    return [
        {"id": item.id, "content": item.content, "username": item.user.username, "created_at": item.created_at}
        for item in comments
    ]


@app.post("/tasks/{task_id}/comments", status_code=201)
def add_comment(task_id: int, payload: CommentCreate, user: CurrentUser, db: DbSession) -> dict:
    get_task_for_user(db, task_id, user)
    comment = TaskComment(task_id=task_id, user_id=user.id, content=payload.content.strip())
    db.add(comment)
    db.add(TaskHistory(task_id=task_id, actor_id=user.id, action="Comment added", details=payload.content[:240]))
    write_audit(db, user.id, "task_comment_added", "task", task_id)
    safe_commit(db)
    return {"id": comment.id, "content": comment.content}


@app.get("/tasks/{task_id}/time-logs")
def list_time_logs(task_id: int, user: CurrentUser, db: DbSession) -> list[dict]:
    get_task_for_user(db, task_id, user)
    logs = db.scalars(select(TaskTimeLog).where(TaskTimeLog.task_id == task_id).order_by(TaskTimeLog.logged_at.desc())).all()
    return [
        {"id": item.id, "hours": item.hours, "note": item.note, "username": item.user.username, "logged_at": item.logged_at}
        for item in logs
    ]


@app.post("/tasks/{task_id}/time-logs", status_code=201)
def add_time_log(task_id: int, payload: TimeLogCreate, user: CurrentUser, db: DbSession) -> dict:
    get_task_for_user(db, task_id, user)
    time_log = TaskTimeLog(task_id=task_id, user_id=user.id, hours=payload.hours, note=payload.note.strip())
    db.add(time_log)
    db.add(TaskHistory(task_id=task_id, actor_id=user.id, action="Time logged", details=f"{payload.hours:g} hours"))
    write_audit(db, user.id, "task_time_logged", "task", task_id)
    safe_commit(db)
    return {"id": time_log.id, "hours": time_log.hours, "note": time_log.note}


@app.get("/tasks/{task_id}/history")
def list_task_history(task_id: int, user: CurrentUser, db: DbSession) -> list[dict]:
    get_task_for_user(db, task_id, user)
    history = db.scalars(select(TaskHistory).where(TaskHistory.task_id == task_id).order_by(TaskHistory.created_at.desc())).all()
    return [
        {"id": item.id, "action": item.action, "details": item.details, "actor": item.actor.username, "created_at": item.created_at}
        for item in history
    ]


@app.get("/reports")
def reports(user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "reports:read")
    task_query = select(Task)
    if not user.role.is_admin:
        task_query = task_query.where(Task.responsibility_id == user.id)
    tasks = db.scalars(task_query).all()
    hours_query = select(func.coalesce(func.sum(TaskTimeLog.hours), 0.0))
    if not user.role.is_admin:
        hours_query = hours_query.where(TaskTimeLog.user_id == user.id)
    return {
        "total_tasks": len(tasks),
        "completed_tasks": sum(task.status.lower() == "done" for task in tasks),
        "open_tasks": sum(task.status.lower() != "done" for task in tasks),
        "estimated_hours": round(sum(task.estimated_hours for task in tasks), 2),
        "logged_hours": round(float(db.scalar(hours_query) or 0), 2),
        "by_status": [
            {"status": status_name, "count": count}
            for status_name, count in sorted(Counter(task.status for task in tasks).items())
        ],
    }


@app.get("/settings")
def list_settings(user: CurrentUser, db: DbSession) -> list[dict]:
    require_permission(user, "settings:manage")
    return [{"key": item.key, "value": item.value} for item in db.scalars(select(SystemSetting).order_by(SystemSetting.key)).all()]


@app.put("/settings/{key}")
def update_setting(key: str, payload: SettingUpdate, user: CurrentUser, db: DbSession) -> dict:
    require_permission(user, "settings:manage")
    setting = db.scalar(select(SystemSetting).where(SystemSetting.key == key))
    if setting is None:
        setting = SystemSetting(key=key, value=payload.value)
        db.add(setting)
    else:
        setting.value = payload.value
    write_audit(db, user.id, "setting_updated", "setting", key)
    safe_commit(db)
    return {"key": setting.key, "value": setting.value}


@app.get("/audit-logs")
def list_audit_logs(
    user: CurrentUser, db: DbSession, limit: int = Query(default=100, ge=1, le=500)
) -> list[dict]:
    require_permission(user, "audit:read")
    logs = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(limit)).all()
    return [
        {
            "id": item.id,
            "actor": item.actor.username if item.actor else "System",
            "action": item.action,
            "entity": item.entity,
            "entity_id": item.entity_id,
            "created_at": item.created_at,
        }
        for item in logs
    ]
