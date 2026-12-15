"""Reads and updates the global kill switch flag persisted in the system_state table.
Called by firewall/engine.py on every request and by routes/control.py and routes/sandbox.py."""

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import SystemState

KILL_SWITCH_KEY = "kill_switch"


def is_killed(db: Session) -> bool:
    """Return True when the global kill switch is engaged in system_state."""
    row = db.get(SystemState, KILL_SWITCH_KEY)
    return row is not None and row.value.strip().lower() == "true"


def set_killed(db: Session, killed: bool) -> bool:
    """Persist the global kill switch state safely under concurrent callers."""
    val = "true" if killed else "false"
    row = db.get(SystemState, KILL_SWITCH_KEY)
    if row is not None:
        row.value = val
        db.commit()
        return bool(killed)

    try:
        db.add(SystemState(key=KILL_SWITCH_KEY, value=val))
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.get(SystemState, KILL_SWITCH_KEY)
        if existing is None:
            raise
        existing.value = val
        db.commit()
    return bool(killed)
