# First-start setup: creates the roles, the built-in detection rules and the initial administrator.
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.core.config import get_settings
from app.core.security import hash_password
from app.models import Role, User

ROLES = {
    "administrator": ["*"],
    "soc_manager": ["read", "triage", "manage_workflow", "reports"],
    "soc_analyst": ["read", "triage"],
    "viewer": ["read"],
}


def seed(db: Session) -> None:
    for name, perms in ROLES.items():
        if not db.scalar(select(Role).where(Role.name == name)):
            db.add(Role(name=name, permissions=perms))
    db.commit()
    from app.services.detection.rules_seed import seed_rules
    seed_rules(db)
    s = get_settings()
    if s.admin_password and not db.scalar(select(User).limit(1)):
        admin = db.scalar(select(Role).where(Role.name == "administrator"))
        db.add(User(username=s.admin_username, email=s.admin_email,
                    password_hash=hash_password(s.admin_password), role_id=admin.id))
        db.commit()
