from __future__ import annotations

import json
import sqlite3
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, AsyncIterator
from urllib.parse import quote

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .alerts import evaluate_alert_rules, seed_starter_alert_rules
from .allowlist import get_allowlist
from .auth import (
    SESSION_COOKIE_NAME,
    build_okta_authorize_url,
    build_otpauth_uri,
    decrypt_secret,
    encrypt_secret,
    exchange_okta_code,
    generate_recovery_codes,
    generate_totp_secret,
    get_okta_config_out,
    hash_password,
    issue_mfa_challenge,
    issue_user_session,
    provision_and_login_okta_claims,
    save_okta_config,
    sha256_hex,
    test_okta_discovery,
    verify_password,
    verify_totp_code,
    verify_user_mfa,
)
from .briefing import generate_briefing
from .clustering import rebuild_clusters
from .config import settings
from .database import Database
from .demo_data import seed_demo_data
from .enrichment import enrich_iocs
from .extraction import ATTACK_VECTOR_RULES, THREAT_ACTOR_KEYWORDS, VENDOR_KEYWORDS
from .feed_quality import compute_all_source_qualities
from .hunt_cql import generate_cql_hunt_for_cluster
from .ingestion import ingest_sources, test_feed
from .integrations import list_integrations, save_integration_key, test_integration_connection
from .intel_feeds import check_hudson_rock_domain
from .misp_export import export_clusters_to_misp, push_clusters_to_misp
from .stix_taxii import export_clusters_to_stix2, export_iocs_to_stix2, parse_stix2_bundle
from .models import (
    AlertEvalResult,
    AlertEventOut,
    AlertRuleCreate,
    AlertRuleOut,
    AlertRuleUpdate,
    AuthProvidersOut,
    BriefingOut,
    BriefingRequest,
    CATEGORY_LABELS,
    ClientProfileCreate,
    ClientProfileOut,
    ClientProfileUpdate,
    ClusterOut,
    CqlHuntOut,
    CveEnrichment,
    EXPLOIT_MATURITY_LABELS,
    ExposureMentionCreate,
    ExposureMentionOut,
    FeedTestRequest,
    FeedTestResponse,
    IOCCreate,
    IOCOut,
    IngestResult,
    IntegrationKeyUpdate,
    IntegrationOut,
    IntegrationSaveResponse,
    IntegrationTestRequest,
    IntegrationTestResponse,
    LoginRequest,
    LoginResponse,
    OrgWatchProfileOut,
    OrgWatchProfileUpdate,
    RansomwareVictimCreate,
    RansomwareVictimOut,
    MfaDisableRequest,
    MfaLoginVerifyRequest,
    MfaSetupResponse,
    MfaVerifySetupRequest,
    MfaVerifySetupResponse,
    MispPushRequest,
    MispPushResult,
    OktaConfigOut,
    OktaConfigUpdate,
    OktaTestResponse,
    PasswordChangeRequest,
    RegisterRequest,
    SchedulerStatusOut,
    SessionOut,
    SourceCreate,
    SourceOut,
    SourceUpdate,
    StatsOut,
    StixImportResult,
    UserOut,
)
from .relevance import score_cluster_relevance
from .scheduler import PollingScheduler


STATIC_DIR = Path(__file__).resolve().parent / "static"


class IngestRequest(BaseModel):
    source_ids: list[int] | None = None
    enrich: bool = True
    recluster: bool = True
    notify_alerts: bool = False


class AlertEvalRequest(BaseModel):
    notify: bool = False


class OktaTestRequest(BaseModel):
    issuer: str


def _client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else None


def _set_session_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=raw_token,
        httponly=True,
        samesite="lax",
        secure=settings.cookie_secure,
        max_age=settings.session_ttl_hours * 3600,
        path="/",
    )


def _clear_session_cookie(response: Response) -> None:
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")


def create_app(
    db_path: Path | str | None = None,
    *,
    enable_scheduler: bool | None = None,
    auth_enabled: bool | None = None,
) -> FastAPI:
    db = Database(db_path=db_path or settings.db_path)
    scheduler = PollingScheduler(db)
    should_start_scheduler = settings.polling_enabled if enable_scheduler is None else enable_scheduler
    require_auth = settings.auth_enabled if auth_enabled is None else auth_enabled

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if should_start_scheduler:
            scheduler.start()
        try:
            yield
        finally:
            scheduler.stop()

    app = FastAPI(
        title="ASTIC CTI Aggregator API",
        version="0.3.0",
        description="Cybersecurity RSS & vulnerability aggregator with CVE/KEV/EPSS scoring, hybrid clustering, scheduled polling, MISP export, watchlist alerting, per-user sessions, TOTP MFA, and Okta OIDC SSO.",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://127.0.0.1:5173", "http://localhost:5173", "http://127.0.0.1:8000", "http://localhost:8000"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.state.db = db
    app.state.scheduler = scheduler
    app.state.auth_enabled = require_auth

    # ---- Auth Dependencies ----

    def _extract_raw_token(request: Request) -> str | None:
        cookie_val = request.cookies.get(SESSION_COOKIE_NAME)
        if cookie_val:
            return cookie_val.strip()
        auth_hdr = request.headers.get("authorization") or ""
        if auth_hdr.lower().startswith("bearer "):
            return auth_hdr[7:].strip()
        return None

    def get_optional_auth(request: Request) -> tuple[UserOut | None, SessionOut | None]:
        raw = _extract_raw_token(request)
        if not raw:
            return None, None
        resolved = db.get_active_session_by_token_hash(sha256_hex(raw))
        return resolved if resolved else (None, None)

    def require_session(request: Request) -> tuple[UserOut | None, SessionOut | None]:
        user, sess = get_optional_auth(request)
        if not require_auth:
            return user, sess
        if user is None or sess is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        return user, sess

    def require_authenticated_user(request: Request) -> tuple[UserOut, SessionOut]:
        user, sess = get_optional_auth(request)
        if user is None or sess is None:
            raise HTTPException(status_code=401, detail="Authentication required")
        return user, sess

    def require_admin(auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session)) -> UserOut | None:
        user, _ = auth
        if not require_auth:
            return user
        if user is None or user.role != "admin":
            raise HTTPException(status_code=403, detail="Administrator role required")
        return user

    # ---- Public Health & Auth Discovery ----

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "db_path": str(db.db_path),
            "scheduler_running": scheduler.is_running,
            "auth_enabled": require_auth,
        }

    @app.get("/api/auth/providers", response_model=AuthProvidersOut)
    def get_auth_providers() -> AuthProvidersOut:
        okta_cfg = get_okta_config_out(db)
        return AuthProvidersOut(
            auth_enabled=require_auth,
            needs_bootstrap=(db.count_users() == 0),
            allow_registration=settings.allow_registration,
            require_mfa=settings.require_mfa,
            okta_enabled=okta_cfg.enabled,
            okta_issuer=okta_cfg.issuer,
        )

    # ---- Local Registration, Sign-In, MFA & Logout ----

    @app.post("/api/auth/register", response_model=LoginResponse, status_code=201)
    def register(payload: RegisterRequest, request: Request, response: Response) -> LoginResponse:
        email = payload.email.strip().lower()
        if "@" not in email or "." not in email.split("@")[-1]:
            raise HTTPException(status_code=400, detail="Enter a valid email address")

        is_first_user = db.count_users() == 0
        if not is_first_user and not settings.allow_registration:
            raise HTTPException(status_code=403, detail="Self-registration is disabled; contact an administrator")

        try:
            user = db.create_user(
                email=email,
                display_name=payload.display_name,
                role="admin" if is_first_user else "analyst",
                auth_provider="local",
                password_hash=hash_password(payload.password),
            )
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="An account with this email already exists")

        raw_token, sess = issue_user_session(
            db,
            user_id=user.id,
            auth_method="password",
            mfa_verified=False,
            ip_address=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
        _set_session_cookie(response, raw_token)
        return LoginResponse(
            status="authenticated",
            user=db.get_user(user.id),
            mfa_setup_recommended=settings.require_mfa,
            session=sess,
        )

    @app.post("/api/auth/login", response_model=LoginResponse)
    def login(payload: LoginRequest, request: Request, response: Response) -> LoginResponse:
        user_row = db.get_user_row_by_email(payload.email)
        if not user_row or not user_row["is_active"]:
            raise HTTPException(status_code=401, detail="Invalid email or password")
        if not user_row.get("password_hash"):
            raise HTTPException(
                status_code=401,
                detail="This account uses Okta SSO sign-in. Click 'Continue with Okta SSO'.",
            )
        if not verify_password(payload.password, user_row["password_hash"]):
            raise HTTPException(status_code=401, detail="Invalid email or password")

        if user_row["mfa_enabled"]:
            challenge_token = issue_mfa_challenge(
                db,
                user_id=user_row["id"],
                auth_method="password+mfa",
                ip_address=_client_ip(request),
                user_agent=request.headers.get("user-agent"),
            )
            return LoginResponse(
                status="mfa_required",
                mfa_challenge_token=challenge_token,
            )

        raw_token, sess = issue_user_session(
            db,
            user_id=user_row["id"],
            auth_method="password",
            mfa_verified=False,
            ip_address=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
        _set_session_cookie(response, raw_token)
        return LoginResponse(
            status="authenticated",
            user=db.get_user(user_row["id"]),
            mfa_setup_recommended=settings.require_mfa,
            session=sess,
        )

    @app.post("/api/auth/mfa/verify-login", response_model=LoginResponse)
    def verify_mfa_login(
        payload: MfaLoginVerifyRequest,
        request: Request,
        response: Response,
    ) -> LoginResponse:
        challenge = db.get_mfa_challenge(sha256_hex(payload.challenge_token))
        if not challenge:
            raise HTTPException(status_code=401, detail="MFA challenge expired or invalid; please sign in again")

        user_row = db.get_user_row(challenge["user_id"])
        if not user_row or not user_row["is_active"] or not user_row["mfa_enabled"]:
            raise HTTPException(status_code=401, detail="MFA verification failed")

        if not verify_user_mfa(db, user_row, payload.code):
            raise HTTPException(status_code=401, detail="Invalid authenticator or recovery code")

        db.mark_mfa_challenge_used(challenge["id"])
        raw_token, sess = issue_user_session(
            db,
            user_id=user_row["id"],
            auth_method=challenge["auth_method"],
            mfa_verified=True,
            ip_address=_client_ip(request),
            user_agent=request.headers.get("user-agent"),
        )
        _set_session_cookie(response, raw_token)
        return LoginResponse(
            status="authenticated",
            user=db.get_user(user_row["id"]),
            session=sess,
        )

    @app.post("/api/auth/logout")
    def logout(request: Request, response: Response) -> dict[str, bool]:
        user, sess = get_optional_auth(request)
        if user and sess:
            db.revoke_session(sess.id, user_id=user.id)
        _clear_session_cookie(response)
        return {"ok": True}

    @app.get("/api/auth/me")
    def get_me(auth: tuple[UserOut, SessionOut] = Depends(require_authenticated_user)) -> dict[str, Any]:
        user, sess = auth
        return {"user": user, "session": sess}

    @app.post("/api/auth/password")
    def change_password(
        payload: PasswordChangeRequest,
        auth: tuple[UserOut, SessionOut] = Depends(require_authenticated_user),
    ) -> dict[str, Any]:
        user, sess = auth
        user_row = db.get_user_row(user.id)
        if not user_row or not user_row.get("password_hash"):
            raise HTTPException(status_code=400, detail="Password changes are only available for local accounts")
        if not verify_password(payload.current_password, user_row["password_hash"]):
            raise HTTPException(status_code=401, detail="Current password is incorrect")
        db.update_user_fields(user.id, password_hash=hash_password(payload.new_password))
        revoked = db.revoke_other_sessions(user.id, keep_session_id=sess.id)
        return {"ok": True, "other_sessions_revoked": revoked}

    # ---- TOTP MFA Enrollment & Recovery Codes ----

    @app.post("/api/auth/mfa/setup", response_model=MfaSetupResponse)
    def start_mfa_setup(
        auth: tuple[UserOut, SessionOut] = Depends(require_authenticated_user),
    ) -> MfaSetupResponse:
        user, _ = auth
        secret = generate_totp_secret()
        db.update_user_fields(user.id, mfa_pending_secret_enc=encrypt_secret(db, secret))
        uri = build_otpauth_uri(secret, user.email, issuer="ASTIC")
        return MfaSetupResponse(
            secret=secret,
            otpauth_uri=uri,
            issuer="ASTIC",
            account_name=user.email,
        )

    @app.post("/api/auth/mfa/verify-setup", response_model=MfaVerifySetupResponse)
    def confirm_mfa_setup(
        payload: MfaVerifySetupRequest,
        auth: tuple[UserOut, SessionOut] = Depends(require_authenticated_user),
    ) -> MfaVerifySetupResponse:
        user, _ = auth
        user_row = db.get_user_row(user.id)
        if not user_row or not user_row.get("mfa_pending_secret_enc"):
            raise HTTPException(status_code=400, detail="Start MFA setup before verifying a code")

        secret = decrypt_secret(db, user_row["mfa_pending_secret_enc"])
        ok, step = verify_totp_code(secret, payload.code)
        if not ok or step is None:
            raise HTTPException(status_code=400, detail="Invalid 6-digit authenticator code")

        plain_codes, hashed_codes = generate_recovery_codes(8)
        db.update_user_fields(
            user.id,
            mfa_enabled=True,
            mfa_secret_enc=encrypt_secret(db, secret),
            mfa_pending_secret_enc=None,
            mfa_last_step=step,
            recovery_codes_json=json.dumps(hashed_codes),
        )
        return MfaVerifySetupResponse(mfa_enabled=True, recovery_codes=plain_codes)

    @app.post("/api/auth/mfa/recovery-codes", response_model=MfaVerifySetupResponse)
    def regenerate_recovery_codes(
        payload: MfaVerifySetupRequest,
        auth: tuple[UserOut, SessionOut] = Depends(require_authenticated_user),
    ) -> MfaVerifySetupResponse:
        user, _ = auth
        user_row = db.get_user_row(user.id)
        if not user_row or not user_row["mfa_enabled"]:
            raise HTTPException(status_code=400, detail="MFA is not enabled on this account")
        if not verify_user_mfa(db, user_row, payload.code):
            raise HTTPException(status_code=401, detail="Invalid authenticator code")
        plain_codes, hashed_codes = generate_recovery_codes(8)
        db.update_user_fields(user.id, recovery_codes_json=json.dumps(hashed_codes))
        return MfaVerifySetupResponse(mfa_enabled=True, recovery_codes=plain_codes)

    @app.post("/api/auth/mfa/disable")
    def disable_mfa(
        payload: MfaDisableRequest,
        auth: tuple[UserOut, SessionOut] = Depends(require_authenticated_user),
    ) -> dict[str, bool]:
        user, _ = auth
        user_row = db.get_user_row(user.id)
        if not user_row or not user_row["mfa_enabled"]:
            raise HTTPException(status_code=400, detail="MFA is not enabled on this account")
        if user_row.get("password_hash"):
            if not payload.password or not verify_password(payload.password, user_row["password_hash"]):
                raise HTTPException(status_code=401, detail="Current password is required to disable MFA")
        if not verify_user_mfa(db, user_row, payload.code):
            raise HTTPException(status_code=401, detail="Invalid authenticator or recovery code")
        db.update_user_fields(
            user.id,
            mfa_enabled=False,
            mfa_secret_enc=None,
            mfa_pending_secret_enc=None,
            mfa_last_step=None,
            recovery_codes_json="[]",
        )
        return {"mfa_enabled": False}

    # ---- Per-User Sessions Management ----

    @app.get("/api/auth/sessions", response_model=list[SessionOut])
    def list_my_sessions(
        auth: tuple[UserOut, SessionOut] = Depends(require_authenticated_user),
    ) -> list[SessionOut]:
        user, sess = auth
        return db.list_user_sessions(user.id, current_session_id=sess.id)

    @app.delete("/api/auth/sessions/{session_id}", status_code=204)
    def revoke_my_session(
        session_id: int,
        auth: tuple[UserOut, SessionOut] = Depends(require_authenticated_user),
    ) -> None:
        user, _ = auth
        if not db.revoke_session(session_id, user_id=user.id):
            raise HTTPException(status_code=404, detail="Session not found")

    @app.post("/api/auth/sessions/revoke-others")
    def revoke_my_other_sessions(
        auth: tuple[UserOut, SessionOut] = Depends(require_authenticated_user),
    ) -> dict[str, int]:
        user, sess = auth
        count = db.revoke_other_sessions(user.id, keep_session_id=sess.id)
        return {"revoked_count": count}

    # ---- Okta OIDC SSO Flow & Admin Config ----

    @app.get("/api/auth/okta/login")
    def okta_login(request: Request, mode: str = Query(default="redirect", pattern="^(redirect|json)$")) -> Response:
        fallback_redirect = str(request.base_url).rstrip("/") + "/api/auth/okta/callback"
        try:
            auth_url, _ = build_okta_authorize_url(db, fallback_redirect_uri=fallback_redirect)
        except RuntimeError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if mode == "json":
            return JSONResponse({"authorization_url": auth_url})
        return RedirectResponse(url=auth_url, status_code=302)

    @app.get("/api/auth/okta/callback")
    def okta_callback(
        request: Request,
        code: str | None = None,
        state: str | None = None,
        error: str | None = None,
        error_description: str | None = None,
    ) -> RedirectResponse:
        if error:
            msg = error_description or error
            return RedirectResponse(url=f"/?auth_error={quote(msg[:220])}", status_code=302)
        if not code or not state:
            return RedirectResponse(
                url="/?auth_error=" + quote("Missing authorization code or state from Okta"),
                status_code=302,
            )
        try:
            claims = exchange_okta_code(db, code=code, state=state)
            outcome = provision_and_login_okta_claims(
                db,
                claims,
                ip_address=_client_ip(request),
                user_agent=request.headers.get("user-agent"),
            )
        except Exception as exc:
            return RedirectResponse(url=f"/?auth_error={quote(str(exc)[:240])}", status_code=302)

        if outcome["status"] == "mfa_required":
            return RedirectResponse(
                url=f"/?mfa_challenge={quote(outcome['mfa_challenge_token'])}",
                status_code=302,
            )

        resp = RedirectResponse(url="/", status_code=302)
        _set_session_cookie(resp, outcome["raw_token"])
        return resp

    @app.get("/api/auth/okta/config", response_model=OktaConfigOut)
    def get_okta_config(_admin: UserOut | None = Depends(require_admin)) -> OktaConfigOut:
        return get_okta_config_out(db)

    @app.put("/api/auth/okta/config", response_model=OktaConfigOut)
    def update_okta_config(
        payload: OktaConfigUpdate,
        _admin: UserOut | None = Depends(require_admin),
    ) -> OktaConfigOut:
        return save_okta_config(db, payload)

    @app.post("/api/auth/okta/test", response_model=OktaTestResponse)
    def test_okta(
        payload: OktaTestRequest,
        _admin: UserOut | None = Depends(require_admin),
    ) -> OktaTestResponse:
        return test_okta_discovery(payload.issuer)

    # ---- Admin User Management ----

    @app.get("/api/auth/users", response_model=list[UserOut])
    def list_all_users(_admin: UserOut | None = Depends(require_admin)) -> list[UserOut]:
        return db.list_users()

    @app.post("/api/auth/users/{user_id}/reset-mfa")
    def admin_reset_mfa(
        user_id: int,
        _admin: UserOut | None = Depends(require_admin),
    ) -> dict[str, bool]:
        if not db.get_user(user_id):
            raise HTTPException(status_code=404, detail="User not found")
        db.update_user_fields(
            user_id,
            mfa_enabled=False,
            mfa_secret_enc=None,
            mfa_pending_secret_enc=None,
            mfa_last_step=None,
            recovery_codes_json="[]",
        )
        return {"ok": True}

    @app.post("/api/auth/users/{user_id}/toggle-active")
    def admin_toggle_user_active(
        user_id: int,
        admin: UserOut | None = Depends(require_admin),
    ) -> UserOut:
        target = db.get_user(user_id)
        if not target:
            raise HTTPException(status_code=404, detail="User not found")
        if admin and target.id == admin.id:
            raise HTTPException(status_code=400, detail="You cannot deactivate your own account")
        new_active = not target.is_active
        updated = db.update_user_fields(user_id, is_active=new_active)
        if not new_active:
            db.revoke_other_sessions(user_id, keep_session_id=None)
        assert updated is not None
        return updated

    # ---- Core CTI Endpoints (Protected by require_session) ----

    @app.get("/api/meta")
    def get_meta(_auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session)) -> dict[str, Any]:
        okta_cfg = get_okta_config_out(db)
        return {
            "categories": CATEGORY_LABELS,
            "exploit_maturity": EXPLOIT_MATURITY_LABELS,
            "attack_vectors": [label for label, _ in ATTACK_VECTOR_RULES],
            "vendors": sorted(VENDOR_KEYWORDS.keys()),
            "threat_actors": sorted(THREAT_ACTOR_KEYWORDS.keys()),
            "llm_enabled": bool(settings.llm_api_key),
            "misp_configured": bool(settings.misp_url and settings.misp_api_key),
            "smtp_configured": bool(settings.smtp_host),
            "okta_enabled": okta_cfg.enabled,
        }

    @app.get("/api/stats", response_model=StatsOut)
    def get_stats(auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session)) -> StatsOut:
        user, _ = auth
        return db.get_stats(user_id=user.id if user else None)

    # ---- Sources CRUD ----

    @app.get("/api/sources", response_model=list[SourceOut])
    def list_sources(
        category: str | None = None,
        enabled_only: bool = False,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[SourceOut]:
        return db.list_sources(enabled_only=enabled_only, category=category)

    @app.get("/api/sources/quality")
    def get_sources_quality(
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> dict[str, Any]:
        qualities = compute_all_source_qualities(db)
        sources = db.list_sources()
        grade_counts: dict[str, int] = {"A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
        unhealthy_count = 0
        stale_count = 0
        items: list[dict[str, Any]] = []
        for s in sources:
            q = qualities.get(s.id) or s.quality
            if q is None:
                continue
            grade_counts[q.grade] = grade_counts.get(q.grade, 0) + 1
            if q.grade == "F" or q.consecutive_failures >= 3 or q.freshness_status == "failing":
                unhealthy_count += 1
            if q.freshness_status == "stale":
                stale_count += 1
            items.append(
                {
                    "id": s.id,
                    "name": s.name,
                    "category": s.category,
                    "feed_type": s.feed_type,
                    "enabled": s.enabled,
                    "quality": q.model_dump(),
                }
            )
        return {
            "total_sources": len(sources),
            "grade_counts": grade_counts,
            "unhealthy_count": unhealthy_count,
            "stale_count": stale_count,
            "sources": items,
        }

    @app.get("/api/sources/{source_id}", response_model=SourceOut)
    def get_source(
        source_id: int,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> SourceOut:
        src = db.get_source(source_id)
        if not src:
            raise HTTPException(status_code=404, detail="Source not found")
        return src

    @app.post("/api/sources", response_model=SourceOut, status_code=201)
    def create_source(
        payload: SourceCreate,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> SourceOut:
        try:
            return db.create_source(payload)
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="A source with this URL already exists")

    @app.put("/api/sources/{source_id}", response_model=SourceOut)
    def update_source(
        source_id: int,
        payload: SourceUpdate,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> SourceOut:
        try:
            updated = db.update_source(source_id, payload)
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Another source already uses this URL")
        if not updated:
            raise HTTPException(status_code=404, detail="Source not found")
        return updated

    @app.delete("/api/sources/{source_id}", status_code=204)
    def delete_source(
        source_id: int,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> None:
        if not db.delete_source(source_id):
            raise HTTPException(status_code=404, detail="Source not found")
        rebuild_clusters(db)

    @app.post("/api/sources/test", response_model=FeedTestResponse)
    def test_source_feed(
        payload: FeedTestRequest,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> FeedTestResponse:
        return test_feed(
            str(payload.url),
            feed_type=payload.feed_type,
            db=db,
            taxii_collection_id=payload.taxii_collection_id,
            auth_header_name=payload.auth_header_name,
            auth_secret=payload.auth_secret,
        )

    @app.post("/api/sources/reset-defaults")
    def reset_defaults(_auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session)) -> dict[str, int]:
        added = db.reset_default_sources()
        return {"added": added}

    # ---- Ingestion, Clustering & Demo Seed ----

    @app.post("/api/ingest", response_model=IngestResult)
    def run_ingest(
        payload: IngestRequest | None = None,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> IngestResult:
        req = payload or IngestRequest()
        res = ingest_sources(
            db,
            source_ids=req.source_ids,
            enrich=req.enrich,
            recluster=req.recluster,
        )
        evaluate_alert_rules(db, notify=req.notify_alerts)
        return res

    @app.post("/api/recluster")
    def run_recluster(
        window_days: int = Query(default=14, ge=1, le=90),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> dict[str, int]:
        count = rebuild_clusters(db, window_days=window_days)
        eval_res = evaluate_alert_rules(db, notify=False)
        return {"clusters_built": count, "new_alerts": eval_res.new_alerts}

    @app.post("/api/demo/seed")
    def run_demo_seed(_auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session)) -> dict[str, int]:
        return seed_demo_data(db)

    # ---- Scheduled Background Polling ----

    @app.get("/api/scheduler", response_model=SchedulerStatusOut)
    def get_scheduler_status(
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> SchedulerStatusOut:
        return scheduler.status()

    @app.post("/api/scheduler/start", response_model=SchedulerStatusOut)
    def start_scheduler(_auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session)) -> SchedulerStatusOut:
        scheduler.start()
        return scheduler.status()

    @app.post("/api/scheduler/stop", response_model=SchedulerStatusOut)
    def stop_scheduler(_auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session)) -> SchedulerStatusOut:
        scheduler.stop()
        return scheduler.status()

    @app.post("/api/scheduler/run-due")
    def run_due_poll(
        force: bool = False,
        notify_alerts: bool = False,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> dict[str, Any]:
        return scheduler.run_once(force=force, notify_alerts=notify_alerts)

    # ---- Clusters & CVEs ----

    @app.get("/api/clusters", response_model=list[ClusterOut])
    def list_clusters(
        search: str | None = None,
        category: str | None = None,
        attack_vector: str | None = None,
        exploit_maturity: str | None = None,
        kev_only: bool = False,
        min_cvss: float | None = Query(default=None, ge=0.0, le=10.0),
        min_epss: float | None = Query(default=None, ge=0.0, le=1.0),
        min_priority: float | None = Query(default=None, ge=0.0, le=100.0),
        hours: int | None = Query(default=None, ge=1, le=2160),
        profile_id: int | None = None,
        relevant_only: bool = False,
        sort: str = Query(default="priority", pattern="^(priority|recent|newest|cvss|epss|sources|relevance|combined)$"),
        limit: int = Query(default=100, ge=1, le=300),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[ClusterOut]:
        since_iso: str | None = None
        if hours is not None:
            dt = datetime.now(timezone.utc) - timedelta(hours=hours)
            since_iso = dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
        db_sort = sort if sort not in ("relevance", "combined") else "priority"
        fetch_limit = max(limit, 250) if (profile_id is not None and (relevant_only or sort in ("relevance", "combined"))) else limit
        clusters = db.list_clusters(
            search=search,
            category=category,
            attack_vector=attack_vector,
            exploit_maturity=exploit_maturity,
            kev_only=kev_only,
            min_cvss=min_cvss,
            min_epss=min_epss,
            min_priority=min_priority,
            since_iso=since_iso,
            sort=db_sort,
            limit=fetch_limit,
        )
        if profile_id is not None:
            profile = db.get_client_profile(profile_id)
            if profile:
                for cl in clusters:
                    cl.relevance = score_cluster_relevance(cl, profile)
                if relevant_only:
                    clusters = [cl for cl in clusters if cl.relevance and cl.relevance.score > 0]
                if sort == "relevance":
                    clusters.sort(
                        key=lambda cl: (
                            cl.relevance.score if cl.relevance else 0.0,
                            cl.priority_score,
                            cl.last_seen,
                        ),
                        reverse=True,
                    )
                elif sort == "combined":
                    clusters.sort(
                        key=lambda cl: (
                            (cl.priority_score * 0.55) + ((cl.relevance.score if cl.relevance else 0.0) * 0.45),
                            cl.priority_score,
                            cl.last_seen,
                        ),
                        reverse=True,
                    )
        return clusters[:limit]

    @app.get("/api/clusters/{cluster_id}", response_model=ClusterOut)
    def get_cluster(
        cluster_id: int,
        profile_id: int | None = None,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> ClusterOut:
        cluster = db.get_cluster(cluster_id)
        if not cluster:
            raise HTTPException(status_code=404, detail="Cluster not found")
        if profile_id is not None:
            profile = db.get_client_profile(profile_id)
            if profile:
                cluster.relevance = score_cluster_relevance(cluster, profile)
        return cluster

    @app.get("/api/clusters/{cluster_id}/iocs", response_model=list[IOCOut])
    def list_cluster_iocs(
        cluster_id: int,
        limit: int = Query(default=50, ge=1, le=200),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[IOCOut]:
        cluster = db.get_cluster(cluster_id)
        if not cluster:
            raise HTTPException(status_code=404, detail="Cluster not found")
        return db.list_active_iocs_for_cluster(cluster, limit=limit)

    @app.get("/api/cves", response_model=list[CveEnrichment])
    def list_cves(
        kev_only: bool = False,
        sort: str = Query(default="priority", pattern="^(priority|recent|cvss)$"),
        limit: int = Query(default=100, ge=1, le=500),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[CveEnrichment]:
        return db.list_cves(kev_only=kev_only, sort=sort, limit=limit)

    @app.get("/api/kev")
    def get_kev_catalog(
        sort: str = Query(default="recent", pattern="^(recent|priority|cvss)$"),
        limit: int = Query(default=200, ge=1, le=500),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> dict[str, Any]:
        return db.get_kev_catalog(sort=sort, limit=limit)

    @app.get("/api/threat-actors")
    def list_threat_actors(
        search: str | None = None,
        limit: int = Query(default=200, ge=1, le=1000),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[dict[str, Any]]:
        return [p.model_dump() for p in db.list_threat_actors(search=search, limit=limit)]

    @app.get("/api/malware-families")
    def list_malware_families_endpoint(
        search: str | None = None,
        platform: str | None = None,
        active_only: bool = False,
        limit: int = Query(default=200, ge=1, le=1000),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[dict[str, Any]]:
        families = db.list_malware_families(
            search=search,
            platform=platform,
            limit=1000 if active_only else limit,
        )
        cluster_hits: dict[str, int] = {}
        for cl in db.list_clusters(limit=250):
            for fam in getattr(cl, "malware_families", []) or []:
                k = fam.strip().lower()
                if k:
                    cluster_hits[k] = cluster_hits.get(k, 0) + 1
        ioc_hits: dict[str, int] = {}
        for ioc in db.list_iocs(include_expired=False, limit=500):
            if ioc.malware_family:
                k = ioc.malware_family.strip().lower()
                if k:
                    ioc_hits[k] = ioc_hits.get(k, 0) + 1
        enriched: list[dict[str, Any]] = []
        for f in families:
            keys = {f.name.lower(), f.common_name.lower(), *(a.lower() for a in f.aliases)}
            c_cnt = sum(cluster_hits.get(k, 0) for k in keys)
            i_cnt = sum(ioc_hits.get(k, 0) for k in keys)
            if active_only and (c_cnt + i_cnt) == 0:
                continue
            enriched.append({**f.model_dump(), "cluster_count": c_cnt, "ioc_count": i_cnt})
        enriched.sort(key=lambda m: (-(m["cluster_count"] + m["ioc_count"]), m["common_name"].lower()))
        return enriched[:limit]

    # ---- Briefings & Scheduled Digests ----

    @app.post("/api/briefing", response_model=BriefingOut)
    def create_briefing(
        payload: BriefingRequest,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> BriefingOut:
        return generate_briefing(db, payload)

    @app.get("/api/digests/{cadence}", response_model=BriefingOut)
    def get_digest(
        cadence: str,
        format: str = Query(default="markdown", pattern="^(markdown|html|json)$"),
        min_score: float = Query(default=0.0, ge=0.0, le=100.0),
        kev_only: bool = False,
        limit: int = Query(default=20, ge=1, le=100),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> BriefingOut:
        cadence_map = {
            "daily": "daily",
            "24h": "daily",
            "3d": "trend_3d",
            "trend_3d": "trend_3d",
            "72h": "trend_3d",
            "weekly": "weekly",
            "7d": "weekly",
        }
        normalized = cadence_map.get(cadence.lower())
        if not normalized:
            raise HTTPException(
                status_code=400,
                detail="Invalid digest cadence. Use one of: daily, trend_3d (or 3d), weekly.",
            )
        req = BriefingRequest(
            cadence=normalized,  # type: ignore[arg-type]
            min_score=min_score,
            kev_only=kev_only,
            limit=limit,
            format=format,  # type: ignore[arg-type]
        )
        return generate_briefing(db, req)

    # ---- MISP Export & Direct Push ----

    @app.get("/api/export/misp")
    def export_misp(
        cluster_id: int | None = None,
        hours: int | None = Query(default=168, ge=1, le=2160),
        min_score: float = Query(default=0.0, ge=0.0, le=100.0),
        kev_only: bool = False,
        tlp: str = Query(default="tlp:clear", pattern="^tlp:(clear|green|amber|red)$"),
        download: bool = False,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> JSONResponse:
        if cluster_id is not None:
            cluster = db.get_cluster(cluster_id)
            if not cluster:
                raise HTTPException(status_code=404, detail="Cluster not found")
            iocs_map = {cluster.id: db.list_active_iocs_for_cluster(cluster)}
            payload = export_clusters_to_misp([cluster], tlp=tlp, single_event=True, iocs_by_cluster=iocs_map)
            filename = f"astic-misp-cluster-{cluster_id}.json"
        else:
            since_iso: str | None = None
            if hours is not None:
                dt = datetime.now(timezone.utc) - timedelta(hours=hours)
                since_iso = dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
            clusters = db.list_clusters(
                kev_only=kev_only,
                min_priority=min_score if min_score > 0 else None,
                since_iso=since_iso,
                sort="priority",
                limit=100,
            )
            iocs_map = {c.id: db.list_active_iocs_for_cluster(c) for c in clusters}
            payload = export_clusters_to_misp(clusters, tlp=tlp, single_event=False, iocs_by_cluster=iocs_map)
            filename = f"astic-misp-bundle-{datetime.now(timezone.utc).strftime('%Y-%m-%d')}.json"

        headers = {"Content-Disposition": f'attachment; filename="{filename}"'} if download else {}
        return JSONResponse(content=payload, headers=headers)

    @app.post("/api/export/misp/push", response_model=MispPushResult)
    def push_misp(
        payload: MispPushRequest,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> MispPushResult:
        if payload.cluster_id is not None:
            cluster = db.get_cluster(payload.cluster_id)
            if not cluster:
                raise HTTPException(status_code=404, detail="Cluster not found")
            clusters = [cluster]
        else:
            dt = datetime.now(timezone.utc) - timedelta(hours=payload.hours)
            since_iso = dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
            clusters = db.list_clusters(
                kev_only=payload.kev_only,
                min_priority=payload.min_score if payload.min_score > 0 else None,
                since_iso=since_iso,
                sort="priority",
                limit=50,
            )
        return push_clusters_to_misp(
            clusters,
            tlp=payload.tlp,
            misp_url=payload.misp_url,
            misp_api_key=payload.misp_api_key,
        )

    # ---- STIX 2.1 Bundle Export ----

    @app.get("/api/export/stix")
    def export_stix(
        cluster_id: int | None = None,
        hours: int | None = Query(default=168, ge=1, le=2160),
        cadence: str | None = None,
        min_score: float = Query(default=0.0, ge=0.0, le=100.0),
        kev_only: bool = False,
        include_iocs: bool = True,
        iocs_only: bool = False,
        tlp: str = Query(default="tlp:clear", pattern="^tlp:(clear|green|amber|red)$"),
        download: bool = False,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> JSONResponse:
        today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if iocs_only:
            iocs = db.list_iocs(include_expired=False, limit=300)
            payload = export_iocs_to_stix2(iocs, tlp=tlp)
            filename = f"astic-stix2-iocs-{today}.json"
        elif cluster_id is not None:
            cluster = db.get_cluster(cluster_id)
            if not cluster:
                raise HTTPException(status_code=404, detail="Cluster not found")
            iocs_map = {cluster.id: db.list_active_iocs_for_cluster(cluster)} if include_iocs else None
            payload = export_clusters_to_stix2([cluster], iocs_by_cluster=iocs_map, tlp=tlp)
            filename = f"astic-stix2-cluster-{cluster_id}.json"
        else:
            cadence_hours = {"daily": 24, "24h": 24, "3d": 72, "trend_3d": 72, "72h": 72, "weekly": 168, "7d": 168}
            eff_hours = cadence_hours.get(cadence.lower(), hours) if cadence else hours
            since_iso: str | None = None
            if eff_hours is not None:
                dt = datetime.now(timezone.utc) - timedelta(hours=eff_hours)
                since_iso = dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")
            clusters = db.list_clusters(
                kev_only=kev_only,
                min_priority=min_score if min_score > 0 else None,
                since_iso=since_iso,
                sort="priority",
                limit=100,
            )
            iocs_map = {c.id: db.list_active_iocs_for_cluster(c) for c in clusters} if include_iocs else None
            payload = export_clusters_to_stix2(clusters, iocs_by_cluster=iocs_map, tlp=tlp)
            filename = f"astic-stix2-bundle-{today}.json"

        headers = {"Content-Disposition": f'attachment; filename="{filename}"'} if download else {}
        return JSONResponse(content=payload, headers=headers)

    # ---- Per-User & Shared Watchlist Alerting Rules ----

    @app.get("/api/alerts/rules", response_model=list[AlertRuleOut])
    def list_alert_rules(
        enabled_only: bool = False,
        auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[AlertRuleOut]:
        user, _ = auth
        return db.list_alert_rules(enabled_only=enabled_only, user_id=user.id if user else None)

    @app.post("/api/alerts/rules", response_model=AlertRuleOut, status_code=201)
    def create_alert_rule(
        payload: AlertRuleCreate,
        shared: bool = False,
        auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> AlertRuleOut:
        user, _ = auth
        if shared and user and user.role != "admin":
            raise HTTPException(status_code=403, detail="Only administrators can create shared org-wide rules")
        owner_id = None if (shared or user is None) else user.id
        try:
            rule = db.create_alert_rule(payload, owner_user_id=owner_id)
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="An alert rule with this name already exists")
        if rule.enabled:
            evaluate_alert_rules(db, notify=False)
            refreshed = db.get_alert_rule(rule.id)
            if refreshed:
                return refreshed
        return rule

    @app.put("/api/alerts/rules/{rule_id}", response_model=AlertRuleOut)
    def update_alert_rule(
        rule_id: int,
        payload: AlertRuleUpdate,
        auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> AlertRuleOut:
        user, _ = auth
        existing = db.get_alert_rule(rule_id)
        if not existing:
            raise HTTPException(status_code=404, detail="Alert rule not found")
        if user and user.role != "admin" and existing.owner_user_id != user.id:
            raise HTTPException(status_code=403, detail="You can only edit your own watchlist rules")
        try:
            updated = db.update_alert_rule(rule_id, payload)
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Another alert rule already uses this name")
        if not updated:
            raise HTTPException(status_code=404, detail="Alert rule not found")
        if updated.enabled:
            evaluate_alert_rules(db, notify=False)
            refreshed = db.get_alert_rule(updated.id)
            if refreshed:
                return refreshed
        return updated

    @app.delete("/api/alerts/rules/{rule_id}", status_code=204)
    def delete_alert_rule(
        rule_id: int,
        auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> None:
        user, _ = auth
        existing = db.get_alert_rule(rule_id)
        if not existing:
            raise HTTPException(status_code=404, detail="Alert rule not found")
        if user and user.role != "admin" and existing.owner_user_id != user.id:
            raise HTTPException(status_code=403, detail="You can only remove your own watchlist rules")
        db.delete_alert_rule(rule_id)

    @app.post("/api/alerts/rules/seed-starters")
    def seed_starters(
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> dict[str, int]:
        added = seed_starter_alert_rules(db)
        eval_res = evaluate_alert_rules(db, notify=False)
        return {"rules_added": added, "new_alerts": eval_res.new_alerts}

    @app.post("/api/alerts/evaluate", response_model=AlertEvalResult)
    def run_alert_eval(
        payload: AlertEvalRequest | None = None,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> AlertEvalResult:
        req = payload or AlertEvalRequest()
        return evaluate_alert_rules(db, notify=req.notify)

    @app.get("/api/alerts/events", response_model=list[AlertEventOut])
    def list_alert_events(
        unacknowledged_only: bool = False,
        rule_id: int | None = None,
        limit: int = Query(default=100, ge=1, le=300),
        auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[AlertEventOut]:
        user, _ = auth
        return db.list_alert_events(
            unacknowledged_only=unacknowledged_only,
            rule_id=rule_id,
            user_id=user.id if user else None,
            limit=limit,
        )

    @app.post("/api/alerts/events/{event_id}/ack")
    def ack_alert(
        event_id: int,
        auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> dict[str, bool]:
        user, _ = auth
        if not db.acknowledge_alert_event(event_id, user_id=user.id if user else None):
            raise HTTPException(status_code=404, detail="Alert event not found")
        return {"acknowledged": True}

    @app.post("/api/alerts/events/ack-all")
    def ack_all_alerts(
        auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> dict[str, int]:
        user, _ = auth
        count = db.acknowledge_all_alerts(user_id=user.id if user else None)
        return {"acknowledged_count": count}

    # ---- Draft CrowdStrike CQL Hunt Generator ----

    @app.get("/api/clusters/{cluster_id}/hunt-cql", response_model=CqlHuntOut)
    def get_cluster_hunt_cql(
        cluster_id: int,
        use_llm: bool = False,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> CqlHuntOut:
        cluster = db.get_cluster(cluster_id)
        if not cluster:
            raise HTTPException(status_code=404, detail="Cluster not found")
        return generate_cql_hunt_for_cluster(db, cluster, allow_llm=use_llm)

    # ---- Expiring IOCs (Pyramid of Pain + TTL) ----

    @app.get("/api/iocs", response_model=list[IOCOut])
    def list_iocs_endpoint(
        ioc_type: str | None = None,
        include_expired: bool = False,
        min_confidence: int | None = Query(default=None, ge=0, le=100),
        search: str | None = None,
        cluster_id: int | None = None,
        limit: int = Query(default=200, ge=1, le=500),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[IOCOut]:
        return db.list_iocs(
            ioc_type=ioc_type,
            include_expired=include_expired,
            min_confidence=min_confidence,
            search=search,
            cluster_id=cluster_id,
            limit=limit,
        )

    @app.post("/api/iocs", response_model=IOCOut, status_code=201)
    def create_ioc_endpoint(
        payload: IOCCreate,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> IOCOut:
        return db.upsert_ioc(payload)

    @app.post("/api/iocs/{ioc_id}/status", response_model=IOCOut)
    def update_ioc_status_endpoint(
        ioc_id: int,
        status: str = Query(..., pattern="^(active|expired|revoked)$"),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> IOCOut:
        updated = db.update_ioc_status(ioc_id, status)
        if not updated:
            raise HTTPException(status_code=404, detail="IOC not found")
        return updated

    @app.delete("/api/iocs/{ioc_id}", status_code=204)
    def delete_ioc_endpoint(
        ioc_id: int,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> None:
        if not db.delete_ioc(ioc_id):
            raise HTTPException(status_code=404, detail="IOC not found")

    @app.post("/api/iocs/expire")
    def expire_iocs_endpoint(
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> dict[str, int]:
        return {"expired_count": db.expire_stale_iocs()}

    @app.post("/api/iocs/import-stix", response_model=StixImportResult)
    def import_stix_endpoint(
        payload: dict[str, Any],
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> StixImportResult:
        if not isinstance(payload, dict):
            raise HTTPException(status_code=400, detail="Expected a STIX 2.1 bundle JSON object")
        if isinstance(payload.get("bundle"), dict):
            bundle_obj = payload["bundle"]
        else:
            bundle_obj = payload
        if not isinstance(bundle_obj.get("objects"), list):
            raise HTTPException(
                status_code=400,
                detail="Invalid STIX 2.1 bundle: missing 'objects' list",
            )
        source_name = str(payload.get("source_name") or "STIX 2.1 Import").strip()[:160] or "STIX 2.1 Import"
        stats: dict[str, Any] = {}
        try:
            _, _entries, iocs = parse_stix2_bundle(
                json.dumps(bundle_obj).encode("utf-8"),
                source_name=source_name,
                allowlist=get_allowlist(db),
                stats_out=stats,
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Failed to parse STIX 2.1 bundle: {exc}")

        imported = 0
        warnings: list[str] = []
        for ioc in iocs:
            try:
                db.upsert_ioc(ioc)
                imported += 1
            except Exception as exc:
                warnings.append(f"Skipped {ioc.ioc_type}:{ioc.value}: {exc}")
        if imported > 0:
            db.link_iocs_to_clusters()

        return StixImportResult(
            objects_parsed=int(stats.get("objects_parsed", len(bundle_obj["objects"]))),
            iocs_imported=imported,
            iocs_dropped_allowlist=int(stats.get("dropped", 0)),
            actors_imported=int(stats.get("actors_count", 0)),
            malware_imported=int(stats.get("malware_count", 0)),
            cves_linked=list(stats.get("cves_linked", [])),
            warnings=warnings[:20],
        )

    # ---- Adversary Activity: Org Watch Profile, Ransomware Leaks & IAB/Stealer Exposures ----

    @app.get("/api/adversary/profile", response_model=OrgWatchProfileOut)
    def get_org_profile_endpoint(
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> OrgWatchProfileOut:
        return db.get_org_watch_profile()

    @app.put("/api/adversary/profile", response_model=OrgWatchProfileOut)
    def update_org_profile_endpoint(
        payload: OrgWatchProfileUpdate,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> OrgWatchProfileOut:
        return db.update_org_watch_profile(payload)

    @app.get("/api/adversary/ransomware", response_model=list[RansomwareVictimOut])
    def list_ransomware_victims_endpoint(
        sector: str | None = None,
        group_name: str | None = None,
        profile_only: bool = False,
        search: str | None = None,
        limit: int = Query(default=120, ge=1, le=300),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[RansomwareVictimOut]:
        return db.list_ransomware_victims(
            sector=sector,
            group_name=group_name,
            profile_only=profile_only,
            search=search,
            limit=limit,
        )

    @app.post("/api/adversary/ransomware", response_model=RansomwareVictimOut, status_code=201)
    def create_ransomware_victim_endpoint(
        payload: RansomwareVictimCreate,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> RansomwareVictimOut:
        return db.upsert_ransomware_victim(payload)

    @app.get("/api/adversary/exposures", response_model=list[ExposureMentionOut])
    def list_exposures_endpoint(
        mention_type: str | None = None,
        status: str | None = None,
        domain: str | None = None,
        limit: int = Query(default=100, ge=1, le=300),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[ExposureMentionOut]:
        return db.list_exposure_mentions(
            mention_type=mention_type,
            status=status,
            domain=domain,
            limit=limit,
        )

    @app.post("/api/adversary/exposures", response_model=ExposureMentionOut, status_code=201)
    def create_exposure_endpoint(
        payload: ExposureMentionCreate,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> ExposureMentionOut:
        return db.create_exposure_mention(payload)

    @app.post("/api/adversary/exposures/{mention_id}/status", response_model=ExposureMentionOut)
    def update_exposure_status_endpoint(
        mention_id: int,
        status: str = Query(..., pattern="^(open|investigating|resolved)$"),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> ExposureMentionOut:
        updated = db.update_exposure_status(mention_id, status)
        if not updated:
            raise HTTPException(status_code=404, detail="Exposure mention not found")
        return updated

    @app.post("/api/adversary/exposures/check-domain")
    def check_domain_exposure_endpoint(
        domain: str = Query(..., min_length=3, max_length=255),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> dict[str, Any]:
        return check_hudson_rock_domain(db, domain)

    @app.post("/api/iocs/enrich")
    def enrich_iocs_endpoint(
        max_lookups: int = Query(default=15, ge=1, le=60),
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> dict[str, int]:
        count = enrich_iocs(db, max_lookups=max_lookups)
        return {"enriched_count": count}

    # ---- Self-Service Integrations & Free-Tier API Keys ----

    @app.get("/api/integrations", response_model=list[IntegrationOut])
    def list_integrations_endpoint(
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[IntegrationOut]:
        return list_integrations(db)

    @app.put("/api/integrations/{provider_id}", response_model=IntegrationSaveResponse)
    def save_integration_key_endpoint(
        provider_id: str,
        payload: IntegrationKeyUpdate,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> IntegrationSaveResponse:
        try:
            integration, unlocked = save_integration_key(db, provider_id, payload.api_key)
            return IntegrationSaveResponse(integration=integration, unlocked_feeds=unlocked)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/integrations/{provider_id}/test", response_model=IntegrationTestResponse)
    def test_integration_endpoint(
        provider_id: str,
        payload: IntegrationTestRequest | None = None,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> IntegrationTestResponse:
        override = payload.api_key if payload else None
        return test_integration_connection(db, provider_id, override_key=override)

    # ---- Multi-Client Organization Profiles ----

    @app.get("/api/profiles", response_model=list[ClientProfileOut])
    def list_client_profiles_endpoint(
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> list[ClientProfileOut]:
        return db.list_client_profiles()

    @app.post("/api/profiles", response_model=ClientProfileOut, status_code=201)
    def create_client_profile_endpoint(
        payload: ClientProfileCreate,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> ClientProfileOut:
        try:
            return db.create_client_profile(payload)
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="A client profile with this name already exists")

    @app.put("/api/profiles/{profile_id}", response_model=ClientProfileOut)
    def update_client_profile_endpoint(
        profile_id: int,
        payload: ClientProfileUpdate,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> ClientProfileOut:
        try:
            updated = db.update_client_profile(profile_id, payload)
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Another client profile already uses this name")
        if not updated:
            raise HTTPException(status_code=404, detail="Client profile not found")
        return updated

    @app.delete("/api/profiles/{profile_id}", status_code=204)
    def delete_client_profile_endpoint(
        profile_id: int,
        _auth: tuple[UserOut | None, SessionOut | None] = Depends(require_session),
    ) -> None:
        if not db.delete_client_profile(profile_id):
            raise HTTPException(status_code=404, detail="Client profile not found")

    # ---- Built-in Web UI Static Serving ----
    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        def serve_index() -> FileResponse:
            return FileResponse(STATIC_DIR / "index.html")

    return app


app = create_app()
