# Detection rule endpoints: list, create, edit with validation and version bump, and a dry-run test over a time range.
from datetime import datetime, timedelta
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session
from app.api.deps import ADMIN, ALL_ROLES, require_roles
from app.core.database import get_db
from app.models import DetectionRule, User
from app.services import audit
from app.services.detection.engine import evaluate_rule
from app.services.detection.validate import validate_definition
from app.utils.time import aware, utcnow

router = APIRouter(prefix="/rules", tags=["rules"])


class RuleIn(BaseModel):
    rule_id: str = Field(pattern=r"^[A-Z0-9-]{3,16}$")
    name: str = Field(min_length=1, max_length=128)
    description: str = Field(default="", max_length=4000)
    severity: str
    definition: dict
    enabled: bool = False
    prerequisites: str = ""


class RulePatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=128)
    description: str | None = Field(default=None, max_length=4000)
    severity: str | None = None
    definition: dict | None = None
    enabled: bool | None = None


class TestIn(BaseModel):
    since: datetime
    until: datetime


def rule_out(r: DetectionRule) -> dict:
    return {"rule_id": r.rule_id, "name": r.name, "description": r.description, "severity": r.severity, "enabled": r.enabled,
            "version": r.version, "definition": r.definition, "prerequisites": r.prerequisites,
            "available": r.definition.get("kind") in ("threshold", "sequence", "indicator_match"), "unavailable_reason": r.definition.get("reason"),
            "updated_at": aware(r.updated_at).isoformat()}


def _get(db, rule_id):
    r = db.scalar(select(DetectionRule).where(DetectionRule.rule_id == rule_id))
    if not r:
        raise HTTPException(404, "Rule not found")
    return r


@router.get("")
def list_rules(_: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    return [rule_out(r) for r in db.scalars(select(DetectionRule).order_by(DetectionRule.rule_id))]


@router.get("/{rule_id}")
def get_rule(rule_id: str, _: User = Depends(require_roles(*ALL_ROLES)), db: Session = Depends(get_db)):
    return rule_out(_get(db, rule_id))


@router.post("", status_code=201)
def create_rule(body: RuleIn, actor: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    if db.scalar(select(DetectionRule).where(DetectionRule.rule_id == body.rule_id)):
        raise HTTPException(409, "Rule ID already exists")
    errs = validate_definition(body.definition, body.severity)
    if errs or (body.enabled and body.definition.get("kind") == "pending"):
        raise HTTPException(422, errs or ["A rule that needs baseline/config cannot be enabled"])
    r = DetectionRule(**body.model_dump(), updated_by=actor.id)
    db.add(r)
    db.commit()
    audit.record(db, "rule_created", actor.id, "rule", r.rule_id, definition=r.definition)
    return rule_out(r)


@router.patch("/{rule_id}")
def patch_rule(rule_id: str, body: RulePatch, actor: User = Depends(require_roles(*ADMIN)), db: Session = Depends(get_db)):
    r = _get(db, rule_id)
    sent = body.model_dump(exclude_unset=True)
    definition, severity = sent.get("definition", r.definition), sent.get("severity", r.severity)
    errs = validate_definition(definition, severity)
    if errs:
        raise HTTPException(422, errs)
    if sent.get("enabled") and definition.get("kind") not in ("threshold", "sequence", "indicator_match"):
        raise HTTPException(422, [definition.get("reason") or "This rule cannot be enabled yet"])
    old = {"definition": r.definition, "severity": r.severity, "enabled": r.enabled, "version": r.version}  # version history lives in audit log
    bump = ("definition" in sent and sent["definition"] != r.definition) or ("severity" in sent and sent["severity"] != r.severity)
    for k, v in sent.items():
        setattr(r, k, v)
    if bump:
        r.version += 1
    r.updated_by, r.updated_at = actor.id, utcnow()
    db.commit()
    audit.record(db, "rule_updated", actor.id, "rule", r.rule_id, previous=old, new_version=r.version, fields=sorted(sent))
    return rule_out(r)


@router.post("/{rule_id}/test")
def test_rule(rule_id: str, body: TestIn, _: User = Depends(require_roles(*ADMIN, "soc_manager", "soc_analyst")), db: Session = Depends(get_db)):
    """Dry run over a historical range; nothing is written."""
    if aware(body.until) - aware(body.since) > timedelta(days=31) or body.until <= body.since:
        raise HTTPException(422, "Range must be positive and at most 31 days")
    r = _get(db, rule_id)
    if r.definition.get("kind") not in ("threshold", "sequence", "indicator_match"):
        raise HTTPException(422, "Rule is not testable: " + str(r.definition.get("reason")))
    matches = evaluate_rule(db, r, aware(body.since), aware(body.until), persist=False)
    return {"rule_id": r.rule_id, "would_create_or_update": len(matches), "matches": matches[:100]}
