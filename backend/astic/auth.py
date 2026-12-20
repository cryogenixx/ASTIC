from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import struct
import time
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import quote, urlencode

import urllib3
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from .config import settings
from .database import Database, utc_now_iso
from .models import (
    OktaConfigOut,
    OktaConfigUpdate,
    OktaTestResponse,
    SessionOut,
    UserOut,
)


SESSION_COOKIE_NAME = "astic_session"
OKTA_MFA_AMR_VALUES = {"mfa", "otp", "hwk", "swk", "sms", "tel", "fido", "user", "pop"}

_DISCOVERY_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_JWKS_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


# ---- Hashing, Encryption & Tokens ----


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def generate_token(nbytes: int = 32) -> str:
    return secrets.token_urlsafe(nbytes)


def _get_fernet(db: Database) -> Fernet:
    raw_secret = settings.secret_key.strip()
    if not raw_secret:
        raw_secret = db.get_meta("server_secret_key") or ""
        if not raw_secret:
            raw_secret = secrets.token_urlsafe(48)
            db.set_meta("server_secret_key", raw_secret)
    key = base64.urlsafe_b64encode(hashlib.sha256(raw_secret.encode("utf-8")).digest())
    return Fernet(key)


def encrypt_secret(db: Database, plaintext: str) -> str:
    return _get_fernet(db).encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_secret(db: Database, ciphertext: str) -> str:
    return _get_fernet(db).decrypt(ciphertext.encode("ascii")).decode("utf-8")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    n, r, p = 16384, 8, 1
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return (
        f"scrypt${n}${r}${p}$"
        f"{base64.b64encode(salt).decode('ascii')}$"
        f"{base64.b64encode(dk).decode('ascii')}"
    )


def verify_password(password: str, stored_hash: str | None) -> bool:
    if not stored_hash or not stored_hash.startswith("scrypt$"):
        return False
    try:
        _, n_s, r_s, p_s, salt_b64, dk_b64 = stored_hash.split("$", 5)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


# ---- RFC 6238 TOTP MFA & Recovery Codes ----


def generate_totp_secret(nbytes: int = 20) -> str:
    return base64.b32encode(secrets.token_bytes(nbytes)).decode("ascii").rstrip("=")


def _b32_decode_nopad(secret_b32: str) -> bytes:
    clean = secret_b32.strip().replace(" ", "").upper()
    pad = "=" * ((8 - len(clean) % 8) % 8)
    return base64.b32decode(clean + pad, casefold=True)


def totp_code(
    secret_b32: str,
    *,
    for_time: float | None = None,
    step: int = 30,
    digits: int = 6,
) -> str:
    ts = time.time() if for_time is None else for_time
    counter = int(ts // step)
    key = _b32_decode_nopad(secret_b32)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10**digits)
    return str(code_int).zfill(digits)


def verify_totp_code(
    secret_b32: str,
    code: str,
    *,
    last_used_step: int | None = None,
    step: int = 30,
    drift_steps: int = 1,
    now_ts: float | None = None,
) -> tuple[bool, int | None]:
    normalized = "".join(ch for ch in code.strip() if ch.isdigit())
    if len(normalized) != 6:
        return False, None
    ts = time.time() if now_ts is None else now_ts
    current_step = int(ts // step)
    for delta in range(-drift_steps, drift_steps + 1):
        candidate_step = current_step + delta
        if last_used_step is not None and candidate_step <= last_used_step:
            continue
        expected = totp_code(secret_b32, for_time=candidate_step * step, step=step)
        if hmac.compare_digest(normalized, expected):
            return True, candidate_step
    return False, None


def build_otpauth_uri(secret_b32: str, email: str, issuer: str = "ASTIC") -> str:
    label = quote(f"{issuer}:{email}", safe=":")
    params = urlencode({"secret": secret_b32, "issuer": issuer, "algorithm": "SHA1", "digits": "6", "period": "30"})
    return f"otpauth://totp/{label}?{params}"


def generate_recovery_codes(count: int = 8) -> tuple[list[str], list[str]]:
    """Return (plaintext_codes, sha256_hashed_codes)."""
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    plain: list[str] = []
    hashed: list[str] = []
    for _ in range(count):
        part1 = "".join(secrets.choice(alphabet) for _ in range(4))
        part2 = "".join(secrets.choice(alphabet) for _ in range(4))
        code = f"{part1}-{part2}"
        plain.append(code)
        hashed.append(sha256_hex(code))
    return plain, hashed


def verify_and_consume_recovery_code(db: Database, user_row: dict[str, Any], code: str) -> bool:
    cleaned = code.strip().upper()
    if not cleaned:
        return False
    stored: list[str] = json.loads(user_row.get("recovery_codes_json") or "[]")
    target = sha256_hex(cleaned)
    remaining: list[str] = []
    matched = False
    for h in stored:
        if not matched and hmac.compare_digest(h, target):
            matched = True
            continue
        remaining.append(h)
    if matched:
        db.update_user_fields(user_row["id"], recovery_codes_json=json.dumps(remaining))
    return matched


def verify_user_mfa(db: Database, user_row: dict[str, Any], code: str) -> bool:
    """Verify either a 6-digit TOTP code (with replay protection) or a single-use recovery code."""
    enc = user_row.get("mfa_secret_enc")
    if not enc:
        return False
    secret_b32 = decrypt_secret(db, enc)
    ok, matched_step = verify_totp_code(
        secret_b32,
        code,
        last_used_step=user_row.get("mfa_last_step"),
    )
    if ok and matched_step is not None:
        db.update_user_fields(user_row["id"], mfa_last_step=matched_step)
        return True
    return verify_and_consume_recovery_code(db, user_row, code)


# ---- Session & MFA Challenge Issuance ----


def issue_user_session(
    db: Database,
    *,
    user_id: int,
    auth_method: str,
    mfa_verified: bool,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> tuple[str, SessionOut]:
    raw_token = generate_token(32)
    expires_at = (
        (datetime.now(timezone.utc) + timedelta(hours=settings.session_ttl_hours))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    session = db.create_session(
        user_id=user_id,
        token_hash=sha256_hex(raw_token),
        auth_method=auth_method,
        mfa_verified=mfa_verified,
        ip_address=ip_address,
        user_agent=user_agent,
        expires_at=expires_at,
    )
    return raw_token, session


def issue_mfa_challenge(
    db: Database,
    *,
    user_id: int,
    auth_method: str,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> str:
    raw_token = generate_token(32)
    expires_at = (
        (datetime.now(timezone.utc) + timedelta(minutes=5))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    db.create_mfa_challenge(
        user_id=user_id,
        token_hash=sha256_hex(raw_token),
        auth_method=auth_method,
        ip_address=ip_address,
        user_agent=user_agent,
        expires_at=expires_at,
    )
    return raw_token


# ---- Okta OIDC SSO Configuration, PKCE & RS256 JWKS Verification ----


def get_okta_runtime_config(db: Database) -> dict[str, Any]:
    raw_json = db.get_meta("okta_config_json")
    stored: dict[str, Any] = json.loads(raw_json) if raw_json else {}

    issuer = (stored.get("issuer") or settings.okta_issuer or "").strip().rstrip("/") or None
    client_id = (stored.get("client_id") or settings.okta_client_id or "").strip() or None

    client_secret: str | None = None
    if stored.get("client_secret_enc"):
        try:
            client_secret = decrypt_secret(db, stored["client_secret_enc"])
        except Exception:
            client_secret = None
    if not client_secret and settings.okta_client_secret:
        client_secret = settings.okta_client_secret.strip()

    redirect_uri = (stored.get("redirect_uri") or settings.okta_redirect_uri or "").strip() or None
    scopes = (stored.get("scopes") or settings.okta_scopes or "openid profile email groups").strip()
    admin_group = (stored.get("admin_group") or settings.okta_admin_group or "").strip() or None

    if "allowed_domains" in stored and stored["allowed_domains"] is not None:
        allowed_domains = [d.strip().lower() for d in stored["allowed_domains"] if d.strip()]
    else:
        allowed_domains = [d.strip().lower() for d in settings.okta_allowed_domains.split(",") if d.strip()]

    trust_idp_mfa = (
        bool(stored["trust_idp_mfa"])
        if "trust_idp_mfa" in stored and stored["trust_idp_mfa"] is not None
        else settings.okta_trust_idp_mfa
    )

    return {
        "enabled": bool(issuer and client_id),
        "issuer": issuer,
        "client_id": client_id,
        "client_secret": client_secret,
        "has_client_secret": bool(client_secret),
        "redirect_uri": redirect_uri,
        "scopes": scopes,
        "admin_group": admin_group,
        "allowed_domains": allowed_domains,
        "trust_idp_mfa": trust_idp_mfa,
    }


def get_okta_config_out(db: Database) -> OktaConfigOut:
    cfg = get_okta_runtime_config(db)
    return OktaConfigOut(
        enabled=cfg["enabled"],
        issuer=cfg["issuer"],
        client_id=cfg["client_id"],
        has_client_secret=cfg["has_client_secret"],
        redirect_uri=cfg["redirect_uri"],
        scopes=cfg["scopes"],
        admin_group=cfg["admin_group"],
        allowed_domains=cfg["allowed_domains"],
        trust_idp_mfa=cfg["trust_idp_mfa"],
    )


def save_okta_config(db: Database, payload: OktaConfigUpdate) -> OktaConfigOut:
    raw_json = db.get_meta("okta_config_json")
    stored: dict[str, Any] = json.loads(raw_json) if raw_json else {}
    updates = payload.model_dump(exclude_unset=True)

    for key in ("issuer", "client_id", "redirect_uri", "scopes", "admin_group", "allowed_domains", "trust_idp_mfa"):
        if key in updates:
            val = updates[key]
            if isinstance(val, str):
                val = val.strip()
                if key == "issuer":
                    val = val.rstrip("/")
                stored[key] = val or None
            else:
                stored[key] = val

    if "client_secret" in updates:
        secret_val = (updates["client_secret"] or "").strip()
        if secret_val:
            stored["client_secret_enc"] = encrypt_secret(db, secret_val)
        elif updates["client_secret"] == "":
            stored.pop("client_secret_enc", None)

    db.set_meta("okta_config_json", json.dumps(stored))
    return get_okta_config_out(db)


def _http_pool() -> urllib3.PoolManager:
    return urllib3.PoolManager(
        timeout=urllib3.Timeout(connect=6.0, read=settings.http_timeout),
        headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
    )


def discover_okta_metadata(issuer: str, *, force_refresh: bool = False) -> dict[str, Any]:
    clean_issuer = issuer.strip().rstrip("/")
    cached = _DISCOVERY_CACHE.get(clean_issuer)
    if not force_refresh and cached and (time.time() - cached[0]) < 3600:
        return cached[1]

    url = f"{clean_issuer}/.well-known/openid-configuration"
    resp = _http_pool().request("GET", url)
    if resp.status != 200:
        raise RuntimeError(f"Okta OIDC discovery returned HTTP {resp.status} for {url}")
    data = json.loads(resp.data.decode("utf-8", errors="replace"))
    for req_key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not data.get(req_key):
            raise RuntimeError(f"Okta OIDC discovery document missing '{req_key}'")
    _DISCOVERY_CACHE[clean_issuer] = (time.time(), data)
    return data


def test_okta_discovery(issuer: str) -> OktaTestResponse:
    try:
        doc = discover_okta_metadata(issuer, force_refresh=True)
        return OktaTestResponse(
            ok=True,
            issuer=doc.get("issuer"),
            authorization_endpoint=doc.get("authorization_endpoint"),
            token_endpoint=doc.get("token_endpoint"),
            jwks_uri=doc.get("jwks_uri"),
        )
    except Exception as exc:
        return OktaTestResponse(ok=False, error=str(exc))


def fetch_okta_jwks(jwks_uri: str, *, force_refresh: bool = False) -> dict[str, Any]:
    cached = _JWKS_CACHE.get(jwks_uri)
    if not force_refresh and cached and (time.time() - cached[0]) < 1800:
        return cached[1]
    resp = _http_pool().request("GET", jwks_uri)
    if resp.status != 200:
        raise RuntimeError(f"Failed to fetch Okta JWKS (HTTP {resp.status})")
    data = json.loads(resp.data.decode("utf-8", errors="replace"))
    _JWKS_CACHE[jwks_uri] = (time.time(), data)
    return data


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(val: str) -> bytes:
    pad = "=" * ((4 - len(val) % 4) % 4)
    return base64.urlsafe_b64decode(val + pad)


def build_pkce_challenge(code_verifier: str) -> str:
    return _b64url_encode(hashlib.sha256(code_verifier.encode("ascii")).digest())


def build_okta_authorize_url(
    db: Database,
    *,
    fallback_redirect_uri: str,
    authorization_endpoint: str | None = None,
) -> tuple[str, str]:
    cfg = get_okta_runtime_config(db)
    if not cfg["enabled"]:
        raise RuntimeError("Okta OIDC is not configured. Configure Okta Issuer and Client ID first.")

    auth_endpoint = authorization_endpoint
    if not auth_endpoint:
        try:
            doc = discover_okta_metadata(cfg["issuer"])
            auth_endpoint = doc["authorization_endpoint"]
        except Exception:
            # Standard Okta OAuth2 authorization endpoint fallback if discovery is temporarily unreachable
            auth_endpoint = f"{cfg['issuer']}/v1/authorize"

    redirect_uri = cfg["redirect_uri"] or fallback_redirect_uri
    state = generate_token(24)
    nonce = generate_token(24)
    code_verifier = generate_token(48)
    code_challenge = build_pkce_challenge(code_verifier)

    expires_at = (
        (datetime.now(timezone.utc) + timedelta(minutes=10))
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )
    db.store_oauth_state(
        state_hash=sha256_hex(state),
        nonce=nonce,
        code_verifier=code_verifier,
        redirect_uri=redirect_uri,
        expires_at=expires_at,
    )

    params = urlencode(
        {
            "client_id": cfg["client_id"],
            "response_type": "code",
            "scope": cfg["scopes"],
            "redirect_uri": redirect_uri,
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
    )
    return f"{auth_endpoint}?{params}", state


def verify_oidc_id_token(
    id_token: str,
    *,
    expected_issuer: str,
    expected_client_id: str,
    expected_nonce: str | None,
    jwks: dict[str, Any],
    now_ts: float | None = None,
) -> dict[str, Any]:
    """Cryptographically verify an RS256 OIDC ID token against Okta JWKS and validate standard claims."""
    parts = id_token.split(".")
    if len(parts) != 3:
        raise ValueError("Malformed JWT id_token")

    header_b64, payload_b64, sig_b64 = parts
    header = json.loads(_b64url_decode(header_b64).decode("utf-8"))
    payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    signature = _b64url_decode(sig_b64)

    if header.get("alg") != "RS256":
        raise ValueError(f"Unsupported ID token algorithm: {header.get('alg')} (expected RS256)")

    kid = header.get("kid")
    keys = jwks.get("keys") or []
    jwk = None
    for k in keys:
        if k.get("kty") == "RSA" and (not kid or k.get("kid") == kid):
            jwk = k
            break
    if not jwk:
        raise ValueError("No matching RSA signing key found in Okta JWKS")

    n_int = int.from_bytes(_b64url_decode(jwk["n"]), "big")
    e_int = int.from_bytes(_b64url_decode(jwk["e"]), "big")
    public_key = rsa.RSAPublicNumbers(e_int, n_int).public_key()

    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
    try:
        public_key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
    except Exception as exc:
        raise ValueError(f"Invalid Okta ID token signature: {exc}") from exc

    # Claim validation
    iss = str(payload.get("iss", "")).rstrip("/")
    if iss != expected_issuer.rstrip("/"):
        raise ValueError(f"ID token issuer mismatch: got '{iss}', expected '{expected_issuer.rstrip('/')}'")

    aud = payload.get("aud")
    aud_list = aud if isinstance(aud, list) else [aud]
    if expected_client_id not in aud_list:
        raise ValueError("ID token audience does not match configured Okta Client ID")

    now = time.time() if now_ts is None else now_ts
    exp = float(payload.get("exp", 0))
    if exp < (now - 60):
        raise ValueError("Okta ID token has expired")

    if expected_nonce is not None:
        token_nonce = str(payload.get("nonce") or "")
        if not hmac.compare_digest(token_nonce, expected_nonce):
            raise ValueError("Okta ID token nonce mismatch")

    return payload


def exchange_okta_code(
    db: Database,
    *,
    code: str,
    state: str,
) -> dict[str, Any]:
    """Consume OAuth state, exchange authorization code with PKCE at Okta, and verify the RS256 id_token."""
    cfg = get_okta_runtime_config(db)
    if not cfg["enabled"]:
        raise ValueError("Okta OIDC is not configured")

    saved_state = db.consume_oauth_state(sha256_hex(state))
    if not saved_state:
        raise ValueError("Invalid or expired Okta OAuth state (possible replay or timeout)")

    doc = discover_okta_metadata(cfg["issuer"])
    form_data: dict[str, str] = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": saved_state["redirect_uri"],
        "client_id": cfg["client_id"],
        "code_verifier": saved_state["code_verifier"],
    }
    if cfg["client_secret"]:
        form_data["client_secret"] = cfg["client_secret"]

    resp = _http_pool().request(
        "POST",
        doc["token_endpoint"],
        body=urlencode(form_data).encode("utf-8"),
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": settings.user_agent,
        },
    )
    if resp.status != 200:
        detail = resp.data.decode("utf-8", errors="replace")[:260]
        raise ValueError(f"Okta token exchange failed (HTTP {resp.status}): {detail}")

    token_payload = json.loads(resp.data.decode("utf-8", errors="replace"))
    id_token = token_payload.get("id_token")
    if not id_token:
        raise ValueError("Okta token response did not contain an id_token")

    jwks = fetch_okta_jwks(doc["jwks_uri"])
    try:
        return verify_oidc_id_token(
            id_token,
            expected_issuer=doc.get("issuer") or cfg["issuer"],
            expected_client_id=cfg["client_id"],
            expected_nonce=saved_state["nonce"],
            jwks=jwks,
        )
    except ValueError:
        # Retry once with fresh JWKS in case Okta rotated signing keys
        jwks_fresh = fetch_okta_jwks(doc["jwks_uri"], force_refresh=True)
        return verify_oidc_id_token(
            id_token,
            expected_issuer=doc.get("issuer") or cfg["issuer"],
            expected_client_id=cfg["client_id"],
            expected_nonce=saved_state["nonce"],
            jwks=jwks_fresh,
        )


def provision_and_login_okta_claims(
    db: Database,
    claims: dict[str, Any],
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
) -> dict[str, Any]:
    """
    Just-in-time provision or link a ASTIC user from verified Okta ID token claims,
    and either issue a full session or return an MFA challenge if local MFA is required.
    """
    cfg = get_okta_runtime_config(db)
    sub = str(claims.get("sub") or "").strip()
    email = str(claims.get("email") or claims.get("preferred_username") or "").strip().lower()
    display_name = str(claims.get("name") or email.split("@")[0] or "Okta User").strip()
    if not sub or not email or "@" not in email:
        raise ValueError("Okta ID token is missing required 'sub' or 'email' claims")

    if cfg["allowed_domains"]:
        domain = email.rsplit("@", 1)[-1].lower()
        if domain not in cfg["allowed_domains"]:
            raise ValueError(f"Email domain '{domain}' is not allowed for Okta SSO sign-in")

    groups = claims.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    groups_lower = {str(g).lower() for g in groups}
    is_admin_group = bool(cfg["admin_group"] and cfg["admin_group"].lower() in groups_lower)

    user_row = db.get_user_row_by_okta_sub(sub) or db.get_user_row_by_email(email)
    if user_row is None:
        role = "admin" if (db.count_users() == 0 or is_admin_group) else "analyst"
        user = db.create_user(
            email=email,
            display_name=display_name,
            role=role,
            auth_provider="okta",
            okta_sub=sub,
        )
        user_row = db.get_user_row(user.id)
        assert user_row is not None
    else:
        if not user_row["is_active"]:
            raise ValueError("This user account has been deactivated")
        updates: dict[str, Any] = {}
        if not user_row.get("okta_sub"):
            updates["okta_sub"] = sub
        if is_admin_group and user_row["role"] != "admin":
            updates["role"] = "admin"
        if display_name and user_row["display_name"] != display_name:
            updates["display_name"] = display_name
        if updates:
            db.update_user_fields(user_row["id"], **updates)
            user_row = db.get_user_row(user_row["id"])
            assert user_row is not None

    amr_list = claims.get("amr") or []
    if isinstance(amr_list, str):
        amr_list = [amr_list]
    idp_mfa_asserted = any(str(a).lower() in OKTA_MFA_AMR_VALUES for a in amr_list)
    mfa_satisfied = idp_mfa_asserted or cfg["trust_idp_mfa"]

    if user_row["mfa_enabled"] and not mfa_satisfied:
        challenge_token = issue_mfa_challenge(
            db,
            user_id=user_row["id"],
            auth_method="okta_oidc+mfa",
            ip_address=ip_address,
            user_agent=user_agent,
        )
        return {
            "status": "mfa_required",
            "mfa_challenge_token": challenge_token,
            "user": db.get_user(user_row["id"]),
        }

    raw_token, session = issue_user_session(
        db,
        user_id=user_row["id"],
        auth_method="okta_oidc",
        mfa_verified=bool(idp_mfa_asserted or cfg["trust_idp_mfa"]),
        ip_address=ip_address,
        user_agent=user_agent,
    )
    return {
        "status": "authenticated",
        "raw_token": raw_token,
        "session": session,
        "user": db.get_user(user_row["id"]),
    }
