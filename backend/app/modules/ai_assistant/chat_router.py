from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import IOC, AIConversation, AIMessage, HuntCase, User, UserSession
from app.db.rls import set_tenant_context
from app.modules.ai_assistant.chat_search import ChatMode, execute_chat_query, extract_observables
from app.modules.auth.dependencies import get_auth_db_session
from app.modules.users.audit import record_audit_event
from app.modules.users.granular_rbac import can_access_record
from app.modules.users.rbac import Permission, require_permission

chat_router = APIRouter(prefix="/chat", tags=["AI Conversational CTI Search"])

Visibility = Literal["private", "shared_users", "shared_team", "org_wide"]


class ConversationCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    default_mode: ChatMode = "intel_search"
    visibility: Visibility = "private"


class ConversationUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=200)
    default_mode: ChatMode | None = None
    visibility: Visibility | None = None


class ChatQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str = Field(min_length=1, max_length=8000)
    mode: ChatMode = "intel_search"
    conversation_id: UUID | None = None
    include_amber: bool = False
    include_red: bool = False


class SendIocsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_name: str = Field(default="AI Chat Extraction", min_length=1, max_length=160)
    classification: Literal["tlp_clear", "tlp_green", "tlp_amber"] = "tlp_green"


class ConvertToInvestigationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, max_length=240)
    priority: Literal["low", "medium", "high", "critical"] = "medium"


class ConversationResponse(BaseModel):
    id: UUID
    title: str
    default_mode: str
    visibility: str
    is_saved_research: bool
    linked_hunt_case_id: UUID | None
    owner_user_id: UUID
    created_at: datetime
    updated_at: datetime


class MessageResponse(BaseModel):
    id: UUID
    conversation_id: UUID
    role: str
    mode: str
    content: str
    citations_json: list[dict[str, Any]]
    observed_vs_inferred_json: dict[str, Any]
    extracted_iocs_json: list[dict[str, Any]]
    provider_used: str | None
    is_offline_fallback: bool
    model_knowledge_only: bool
    created_at: datetime


def _bind(db: Session, user: User) -> None:
    assert user.organization_id is not None
    set_tenant_context(db, user.organization_id, actor_user_id=user.id, actor_role=user.role)


def _conv_resp(c: AIConversation) -> ConversationResponse:
    return ConversationResponse(
        id=c.id,
        title=c.title,
        default_mode=c.default_mode,
        visibility=c.visibility,
        is_saved_research=bool(c.is_saved_research),
        linked_hunt_case_id=c.linked_hunt_case_id,
        owner_user_id=c.owner_user_id,
        created_at=c.created_at,
        updated_at=c.updated_at,
    )


def _msg_resp(m: AIMessage) -> MessageResponse:
    return MessageResponse(
        id=m.id,
        conversation_id=m.conversation_id,
        role=m.role,
        mode=m.mode,
        content=m.content,
        citations_json=list(m.citations_json or []),
        observed_vs_inferred_json=dict(m.observed_vs_inferred_json or {}),
        extracted_iocs_json=list(m.extracted_iocs_json or []),
        provider_used=m.provider_used,
        is_offline_fallback=bool(m.is_offline_fallback),
        model_knowledge_only=bool(m.model_knowledge_only),
        created_at=m.created_at,
    )


def _get_accessible_conversation(
    db: Session,
    user: User,
    conversation_id: UUID,
    *,
    require_edit: bool = False,
) -> AIConversation:
    assert user.organization_id is not None
    conv = db.execute(
        select(AIConversation).where(
            AIConversation.id == conversation_id,
            AIConversation.organization_id == user.organization_id,
        )
    ).scalar_one_or_none()
    if conv is None or not can_access_record(
        db,
        user,
        organization_id=user.organization_id,
        entity_type="ai_conversation",
        entity_id=conv.id,
        owner_user_id=conv.owner_user_id,
        visibility=conv.visibility,
        require_edit=require_edit,
    ):
        raise HTTPException(status_code=404, detail="Conversation not found.")
    return conv


@chat_router.post("/query")
def post_chat_query(
    payload: ChatQueryRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    _sess, user = auth
    assert user.organization_id is not None
    if payload.include_red:
        raise HTTPException(
            status_code=403,
            detail="TLP:RED records are hard-blocked from conversational AI search.",
        )
    _bind(db, user)

    conv: AIConversation | None = None
    if payload.conversation_id is not None:
        conv = _get_accessible_conversation(db, user, payload.conversation_id, require_edit=True)
    else:
        conv = AIConversation(
            id=uuid4(),
            organization_id=user.organization_id,
            owner_user_id=user.id,
            title=payload.query.strip()[:80] or "New CTI Search",
            default_mode=payload.mode,
            visibility="private",
        )
        db.add(conv)
        db.flush()

    user_msg = AIMessage(
        id=uuid4(),
        organization_id=user.organization_id,
        conversation_id=conv.id,
        role="user",
        mode=payload.mode,
        content=payload.query.strip(),
        extracted_iocs_json=extract_observables(payload.query),
    )
    db.add(user_msg)

    result = execute_chat_query(
        db,
        user=user,
        query=payload.query,
        mode=payload.mode,
        include_amber=payload.include_amber,
    )

    asst_msg = AIMessage(
        id=uuid4(),
        organization_id=user.organization_id,
        conversation_id=conv.id,
        role="assistant",
        mode=payload.mode,
        content=result["content"],
        citations_json=result["citations"],
        observed_vs_inferred_json=result["observed_vs_inferred"],
        extracted_iocs_json=result["extracted_iocs"],
        provider_used=result["provider_used"],
        is_offline_fallback=result["is_offline_fallback"],
        model_knowledge_only=result["model_knowledge_only"],
    )
    db.add(asst_msg)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        action="ai.chat_query",
        target_type="ai_conversation",
        target_id=str(conv.id),
        details={
            "mode": payload.mode,
            "citation_count": len(result["citations"]),
            "excluded_tlp_count": result["excluded_tlp_count"],
            "excluded_visibility_count": result["excluded_visibility_count"],
            "provider_used": result["provider_used"],
            "is_offline_fallback": result["is_offline_fallback"],
            "model_knowledge_only": result["model_knowledge_only"],
        },
    )
    db.commit()
    return {
        "conversation_id": str(conv.id),
        "message_id": str(asst_msg.id),
        **result,
    }


@chat_router.get("/conversations", response_model=list[ConversationResponse])
def list_conversations(
    limit: int = Query(default=30, ge=1, le=100),  # noqa: B008
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> list[ConversationResponse]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind(db, user)
    rows = (
        db.execute(
            select(AIConversation)
            .where(AIConversation.organization_id == user.organization_id)
            .order_by(AIConversation.updated_at.desc())
            .limit(limit)
        )
        .scalars()
        .all()
    )
    visible = [
        c
        for c in rows
        if can_access_record(
            db,
            user,
            organization_id=user.organization_id,
            entity_type="ai_conversation",
            entity_id=c.id,
            owner_user_id=c.owner_user_id,
            visibility=c.visibility,
            require_edit=False,
        )
    ]
    return [_conv_resp(c) for c in visible]


@chat_router.post(
    "/conversations",
    response_model=ConversationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_conversation(
    payload: ConversationCreateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ConversationResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind(db, user)
    conv = AIConversation(
        id=uuid4(),
        organization_id=user.organization_id,
        owner_user_id=user.id,
        title=payload.title.strip(),
        default_mode=payload.default_mode,
        visibility=payload.visibility,
    )
    db.add(conv)
    db.commit()
    db.refresh(conv)
    return _conv_resp(conv)


@chat_router.get("/conversations/{conversation_id}")
def get_conversation_detail(
    conversation_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind(db, user)
    conv = _get_accessible_conversation(db, user, conversation_id, require_edit=False)
    msgs = (
        db.execute(
            select(AIMessage)
            .where(
                AIMessage.conversation_id == conv.id,
                AIMessage.organization_id == user.organization_id,
            )
            .order_by(AIMessage.created_at.asc())
        )
        .scalars()
        .all()
    )
    return {"conversation": _conv_resp(conv), "messages": [_msg_resp(m) for m in msgs]}


@chat_router.patch("/conversations/{conversation_id}", response_model=ConversationResponse)
def update_conversation(
    conversation_id: UUID,
    payload: ConversationUpdateRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ConversationResponse:
    _sess, user = auth
    assert user.organization_id is not None
    _bind(db, user)
    conv = _get_accessible_conversation(db, user, conversation_id, require_edit=True)
    updates = payload.model_dump(exclude_unset=True)
    for k, v in updates.items():
        setattr(conv, k, v.strip() if isinstance(v, str) else v)
    db.commit()
    db.refresh(conv)
    return _conv_resp(conv)


@chat_router.delete("/conversations/{conversation_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_conversation(
    conversation_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> None:
    _sess, user = auth
    assert user.organization_id is not None
    _bind(db, user)
    conv = _get_accessible_conversation(db, user, conversation_id, require_edit=True)
    db.delete(conv)
    db.commit()


@chat_router.post("/conversations/{conversation_id}/save-to-research")
def save_conversation_to_research(
    conversation_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> ConversationResponse:
    _sess, user = auth
    _bind(db, user)
    conv = _get_accessible_conversation(db, user, conversation_id, require_edit=True)
    conv.is_saved_research = True
    db.commit()
    db.refresh(conv)
    return _conv_resp(conv)


@chat_router.post("/conversations/{conversation_id}/extract-iocs")
def extract_iocs_from_conversation(
    conversation_id: UUID,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.INTEL_READ)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind(db, user)
    conv = _get_accessible_conversation(db, user, conversation_id, require_edit=False)
    msgs = (
        db.execute(
            select(AIMessage).where(
                AIMessage.conversation_id == conv.id,
                AIMessage.organization_id == user.organization_id,
            )
        )
        .scalars()
        .all()
    )
    all_text = "\n".join(m.content for m in msgs)
    return {"conversation_id": str(conv.id), "iocs": extract_observables(all_text)}


@chat_router.post("/conversations/{conversation_id}/send-iocs-to-manager")
def send_iocs_to_manager(
    conversation_id: UUID,
    payload: SendIocsRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind(db, user)
    conv = _get_accessible_conversation(db, user, conversation_id, require_edit=True)
    msgs = (
        db.execute(
            select(AIMessage).where(
                AIMessage.conversation_id == conv.id,
                AIMessage.organization_id == user.organization_id,
            )
        )
        .scalars()
        .all()
    )
    extracted = extract_observables("\n".join(m.content for m in msgs))
    created = 0
    for item in extracted:
        if item["type"] not in ("ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256", "email"):
            continue
        existing = db.execute(
            select(IOC).where(
                IOC.organization_id == user.organization_id,
                IOC.ioc_type == item["type"],
                IOC.normalized_value == item["normalized_value"],
            )
        ).scalar_one_or_none()
        if existing is not None:
            continue
        db.add(
            IOC(
                id=uuid4(),
                organization_id=user.organization_id,
                ioc_type=item["type"],
                raw_value=item["raw_value"],
                normalized_value=item["normalized_value"],
                defanged_value=item["defanged_value"],
                source_name=payload.source_name,
                classification=payload.classification,
                epistemic_label="source_claim",
                created_by_user_id=user.id,
            )
        )
        created += 1
    db.commit()
    return {"conversation_id": str(conv.id), "created_count": created, "scanned": len(extracted)}


@chat_router.post("/conversations/{conversation_id}/convert-to-investigation")
def convert_conversation_to_investigation(
    conversation_id: UUID,
    payload: ConvertToInvestigationRequest,
    auth: tuple[UserSession, User] = Depends(  # noqa: B008
        require_permission(Permission.CASES_MANAGE, enforce_csrf=True)
    ),
    db: Session = Depends(get_auth_db_session),  # noqa: B008
) -> dict[str, Any]:
    _sess, user = auth
    assert user.organization_id is not None
    _bind(db, user)
    conv = _get_accessible_conversation(db, user, conversation_id, require_edit=True)
    if conv.linked_hunt_case_id is not None:
        return {
            "conversation_id": str(conv.id),
            "hunt_case_id": str(conv.linked_hunt_case_id),
            "reused": True,
        }
    case = HuntCase(
        id=uuid4(),
        organization_id=user.organization_id,
        case_code=f"HUNT-AI-{str(uuid4())[:6].upper()}",
        title=(payload.title or f"AI Research: {conv.title}")[:240],
        summary="Converted from M38-M39 conversational CTI search thread.",
        priority=payload.priority,
        status="open",
        owner_user_id=user.id,
    )
    db.add(case)
    db.flush()
    conv.linked_hunt_case_id = case.id
    db.commit()
    return {
        "conversation_id": str(conv.id),
        "hunt_case_id": str(case.id),
        "case_code": case.case_code,
        "reused": False,
    }
