from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from ..auth import CurrentUser
from ..db import get_db
from .. import settings as s
import json

router = APIRouter(prefix="/api/wizard", tags=["wizard"])


class WizardState(BaseModel):
    current_step: int = 1
    answers: dict = Field(default_factory=dict)


def _read() -> WizardState:
    data = get_db().get_runtime_json("wizard_state", {})
    if not isinstance(data, dict):
        state = WizardState()
    else:
        try:
            state = WizardState(**data)
        except Exception:
            state = WizardState()
    _hydrate_downstream_from_pay_config(state)
    return state


def _needs_downstream_hydration(key: str, value: object) -> bool:
    if not isinstance(value, dict):
        return True
    if not any(v not in (None, "", {}, []) for v in value.values()):
        return True
    if key == "cpa":
        return not (value.get("base_url") and value.get("admin_key"))
    if key == "team_system":
        return not (value.get("base_url") and value.get("username") and value.get("password"))
    return False


def _read_pay_config() -> dict:
    try:
        return json.loads(s.PAY_CONFIG_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _hydrate_downstream_from_pay_config(state: WizardState) -> None:
    """Restore downstream wizard fields from the exported pay config when empty."""
    pay_cfg = _read_pay_config()
    if not isinstance(state.answers, dict) or not isinstance(pay_cfg, dict):
        return
    for key in ("team_system", "cpa"):
        existing = state.answers.get(key)
        source = pay_cfg.get(key)
        if _needs_downstream_hydration(key, existing) and isinstance(source, dict) and source:
            state.answers[key] = source


def _write(state: WizardState) -> None:
    get_db().set_runtime_json("wizard_state", state.model_dump())


@router.get("/state")
def get_state(user: str = CurrentUser):
    return _read()


@router.post("/state")
def set_state(state: WizardState, user: str = CurrentUser):
    _write(state)
    return {"ok": True}
