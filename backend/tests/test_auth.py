from __future__ import annotations

import base64
import json
import socket
import tempfile
import threading
import time
import unittest
from http.cookies import SimpleCookie
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import urllib3
import uvicorn
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from astic.api import create_app
from astic.auth import (
    build_okta_authorize_url,
    provision_and_login_okta_claims,
    save_okta_config,
    totp_code,
    verify_oidc_id_token,
    verify_totp_code,
)
from astic.database import Database
from astic.models import OktaConfigUpdate


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _sign_rs256_jwt(private_key: rsa.RSAPrivateKey, header: dict, payload: dict) -> str:
    h_b64 = _b64url(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = private_key.sign(
        f"{h_b64}.{p_b64}".encode("ascii"),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    return f"{h_b64}.{p_b64}.{_b64url(sig)}"


def _rsa_pub_to_jwk(public_key: rsa.RSAPublicKey, kid: str) -> dict:
    nums = public_key.public_numbers()
    n_bytes = nums.n.to_bytes((nums.n.bit_length() + 7) // 8, "big")
    e_bytes = nums.e.to_bytes((nums.e.bit_length() + 7) // 8, "big")
    return {
        "kty": "RSA",
        "use": "sig",
        "alg": "RS256",
        "kid": kid,
        "n": _b64url(n_bytes),
        "e": _b64url(e_bytes),
    }


def _extract_cookie(resp: urllib3.BaseHTTPResponse, name: str = "astic_session") -> str | None:
    for header_val in resp.headers.getlist("set-cookie"):
        jar = SimpleCookie()
        jar.load(header_val)
        if name in jar and jar[name].value:
            return f"{name}={jar[name].value}"
    return None


class ASTICAuthMfaOktaTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmpdir.name) / "auth_test.db"

    def tearDown(self) -> None:
        self.tmpdir.cleanup()

    def test_okta_rs256_jwks_verification_and_jit_provisioning(self) -> None:
        db = Database(db_path=self.db_path)
        save_okta_config(
            db,
            OktaConfigUpdate(
                issuer="https://acme.okta.com/oauth2/default",
                client_id="0oa1234567890",
                admin_group="ASTIC-Admins",
                allowed_domains=["acme.example"],
                trust_idp_mfa=True,
            ),
        )

        auth_url, state = build_okta_authorize_url(
            db,
            fallback_redirect_uri="http://127.0.0.1:8000/api/auth/okta/callback",
            authorization_endpoint="https://acme.okta.com/oauth2/default/v1/authorize",
        )
        qs = parse_qs(urlparse(auth_url).query)
        self.assertEqual(qs["code_challenge_method"], ["S256"])
        self.assertEqual(qs["state"], [state])
        nonce = qs["nonce"][0]

        # Generate real RSA 2048-bit keypair and JWKS
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwks = {"keys": [_rsa_pub_to_jwk(priv.public_key(), kid="okta-key-1")]}
        now = int(time.time())
        claims = {
            "iss": "https://acme.okta.com/oauth2/default",
            "aud": "0oa1234567890",
            "sub": "00u987654321",
            "email": "jane.soc@acme.example",
            "name": "Jane SOC",
            "groups": ["Everyone", "ASTIC-Admins"],
            "amr": ["pwd", "mfa", "otp"],
            "nonce": nonce,
            "iat": now,
            "exp": now + 600,
        }
        token = _sign_rs256_jwt(priv, {"alg": "RS256", "kid": "okta-key-1", "typ": "JWT"}, claims)

        verified = verify_oidc_id_token(
            token,
            expected_issuer="https://acme.okta.com/oauth2/default",
            expected_client_id="0oa1234567890",
            expected_nonce=nonce,
            jwks=jwks,
        )
        self.assertEqual(verified["email"], "jane.soc@acme.example")

        # Tampered nonce or alg:none must fail
        with self.assertRaises(ValueError):
            verify_oidc_id_token(
                token,
                expected_issuer="https://acme.okta.com/oauth2/default",
                expected_client_id="0oa1234567890",
                expected_nonce="wrong-nonce",
                jwks=jwks,
            )

        # JIT provision Okta admin user & honor Okta amr MFA
        outcome = provision_and_login_okta_claims(db, verified, ip_address="10.0.0.5", user_agent="pytest")
        self.assertEqual(outcome["status"], "authenticated")
        self.assertEqual(outcome["user"].role, "admin")
        self.assertEqual(outcome["user"].auth_provider, "okta")
        self.assertTrue(outcome["session"].mfa_verified)

        # Disallowed email domain rejected
        bad_claims = {**claims, "sub": "00u0000", "email": "outsider@evil.example"}
        with self.assertRaises(ValueError):
            provision_and_login_okta_claims(db, bad_claims)

    def test_auth_sessions_mfa_recovery_and_per_user_isolation_e2e(self) -> None:
        app = create_app(db_path=self.db_path, enable_scheduler=False, auth_enabled=True)

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()

        config = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, daemon=True)
        thread.start()

        base = f"http://127.0.0.1:{port}"
        http = urllib3.PoolManager()
        for _ in range(40):
            try:
                if http.request("GET", f"{base}/api/health").status == 200:
                    break
            except Exception:
                time.sleep(0.05)

        def req(method: str, path: str, body: dict | None = None, cookie: str | None = None):
            headers = {"Content-Type": "application/json"}
            if cookie:
                headers["Cookie"] = cookie
            data = json.dumps(body).encode("utf-8") if body is not None else None
            return http.request(method, f"{base}{path}", body=data, headers=headers)

        try:
            # 1. Protected routes reject unauthenticated requests
            self.assertEqual(req("GET", "/api/clusters").status, 401)
            self.assertEqual(req("GET", "/api/sources").status, 401)
            self.assertEqual(req("GET", "/api/alerts/rules").status, 401)

            prov = json.loads(req("GET", "/api/auth/providers").data)
            self.assertTrue(prov["auth_enabled"])
            self.assertTrue(prov["needs_bootstrap"])

            # 2. First registered user bootstraps as Admin
            reg_admin = req(
                "POST",
                "/api/auth/register",
                {"email": "admin@corp.example", "display_name": "Admin User", "password": "SuperSecurePassword123!"},
            )
            self.assertEqual(reg_admin.status, 201)
            admin_cookie = _extract_cookie(reg_admin)
            self.assertIsNotNone(admin_cookie)
            self.assertEqual(json.loads(reg_admin.data)["user"]["role"], "admin")

            # Seed sample intel as admin
            self.assertEqual(req("POST", "/api/demo/seed", cookie=admin_cookie).status, 200)

            # 3. Enroll TOTP MFA for Admin & verify replay protection + recovery codes
            setup_res = json.loads(req("POST", "/api/auth/mfa/setup", cookie=admin_cookie).data)
            secret = setup_res["secret"]
            self.assertIn("otpauth://totp/", setup_res["otpauth_uri"])

            valid_code = totp_code(secret)
            verify_res = req("POST", "/api/auth/mfa/verify-setup", {"code": valid_code}, cookie=admin_cookie)
            self.assertEqual(verify_res.status, 200)
            recovery_codes = json.loads(verify_res.data)["recovery_codes"]
            self.assertEqual(len(recovery_codes), 8)

            # 4. Login with password now requires MFA challenge (no cookie issued yet)
            login_step1 = req(
                "POST",
                "/api/auth/login",
                {"email": "admin@corp.example", "password": "SuperSecurePassword123!"},
            )
            self.assertEqual(login_step1.status, 200)
            self.assertIsNone(_extract_cookie(login_step1))
            step1_body = json.loads(login_step1.data)
            self.assertEqual(step1_body["status"], "mfa_required")
            challenge_token = step1_body["mfa_challenge_token"]

            # Replaying the exact same TOTP code from setup step must be rejected!
            replay_res = req(
                "POST",
                "/api/auth/mfa/verify-login",
                {"challenge_token": challenge_token, "code": valid_code},
            )
            self.assertEqual(replay_res.status, 401)

            # Completing MFA login with a single-use recovery code succeeds and opens a 2nd session
            mfa_ok = req(
                "POST",
                "/api/auth/mfa/verify-login",
                {"challenge_token": challenge_token, "code": recovery_codes[0]},
            )
            self.assertEqual(mfa_ok.status, 200)
            admin_cookie_2 = _extract_cookie(mfa_ok)
            self.assertIsNotNone(admin_cookie_2)
            self.assertTrue(json.loads(mfa_ok.data)["session"]["mfa_verified"])

            # 5. Active sessions listing & revoking other sessions
            sessions = json.loads(req("GET", "/api/auth/sessions", cookie=admin_cookie_2).data)
            self.assertEqual(len(sessions), 2)
            rev = json.loads(req("POST", "/api/auth/sessions/revoke-others", cookie=admin_cookie_2).data)
            self.assertEqual(rev["revoked_count"], 1)
            # First session cookie is now immediately rejected
            self.assertEqual(req("GET", "/api/auth/me", cookie=admin_cookie).status, 401)
            self.assertEqual(req("GET", "/api/auth/me", cookie=admin_cookie_2).status, 200)

            # 6. Second user registers as Analyst (non-admin) & per-user watchlist isolation works
            reg_a = req(
                "POST",
                "/api/auth/register",
                {"email": "analyst.a@corp.example", "display_name": "Analyst A", "password": "AnalystPassword123!"},
            )
            self.assertEqual(reg_a.status, 201)
            cookie_a = _extract_cookie(reg_a)
            self.assertEqual(json.loads(reg_a.data)["user"]["role"], "analyst")

            # Non-admin blocked from Okta admin config
            self.assertEqual(req("GET", "/api/auth/okta/config", cookie=cookie_a).status, 403)

            # Admin configures Okta SSO
            okta_save = req(
                "PUT",
                "/api/auth/okta/config",
                {
                    "issuer": "https://corp.okta.com/oauth2/default",
                    "client_id": "0oa_test_client",
                    "admin_group": "ASTIC-Admins",
                },
                cookie=admin_cookie_2,
            )
            self.assertEqual(okta_save.status, 200)
            self.assertTrue(json.loads(okta_save.data)["enabled"])
            self.assertTrue(json.loads(req("GET", "/api/auth/providers").data)["okta_enabled"])

            # Analyst A creates a private watchlist rule
            priv_rule = req(
                "POST",
                "/api/alerts/rules",
                {"name": "Analyst A Okta Watch", "vendors": ["Okta"]},
                cookie=cookie_a,
            )
            self.assertEqual(priv_rule.status, 201)
            priv_rule_id = json.loads(priv_rule.data)["id"]

            # Analyst B registers and cannot see or delete Analyst A's private watchlist rule
            reg_b = req(
                "POST",
                "/api/auth/register",
                {"email": "analyst.b@corp.example", "display_name": "Analyst B", "password": "AnalystPassword456!"},
            )
            cookie_b = _extract_cookie(reg_b)
            rules_b = json.loads(req("GET", "/api/alerts/rules", cookie=cookie_b).data)
            self.assertFalse(any(r["id"] == priv_rule_id for r in rules_b))
            self.assertEqual(req("DELETE", f"/api/alerts/rules/{priv_rule_id}", cookie=cookie_b).status, 403)
        finally:
            server.should_exit = True
            thread.join(timeout=3)


if __name__ == "__main__":
    unittest.main()
