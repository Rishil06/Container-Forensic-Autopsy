"""Agent -> pipeline contract. Protected by the X-Ingest-Token header."""
import base64
import hmac
from typing import Any, Optional

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel

from app.config import settings
from app.services import containers as svc
from evidence.evidence_manager import UnknownContainer, get_manager

router = APIRouter(prefix="/internal", tags=["internal (agent)"])


def auth(x_ingest_token: str = Header(default="")):
    if not hmac.compare_digest(x_ingest_token, settings.ingest_token):
        raise HTTPException(401, "bad ingest token")


class IngestEvent(BaseModel):
    container_id: str
    artifact_type: str
    event_time: Any
    source: str
    payload: dict = {}
    attachment_b64: Optional[str] = None


class GapIn(BaseModel):
    container_id: Optional[str] = None
    artifact_type: str
    reason: str
    occurred_at: Optional[Any] = None


@router.post("/containers", dependencies=[Depends(auth)])
def upsert_container(meta: dict):
    if "container_id" not in meta:
        raise HTTPException(422, "container_id required")
    return svc.upsert_container(meta)


@router.get("/resolve/{prefix}", dependencies=[Depends(auth)])
def resolve(prefix: str):
    cid = svc.resolve_container_id(prefix)
    if not cid:
        raise HTTPException(404, "unknown container")
    return {"container_id": cid}


@router.post("/ingest", dependencies=[Depends(auth)])
def ingest(ev: IngestEvent):
    att = base64.b64decode(ev.attachment_b64) if ev.attachment_b64 else None
    try:
        return get_manager().ingest(ev.container_id, ev.artifact_type, ev.event_time, ev.source, ev.payload, att)
    except UnknownContainer:
        raise HTTPException(404, "unknown container - register it via /internal/containers first")
    except ValueError as e:
        raise HTTPException(422, str(e))


@router.post("/gaps", dependencies=[Depends(auth)])
def gap(g: GapIn):
    return get_manager().record_gap(g.container_id, g.artifact_type, g.reason, g.occurred_at)
