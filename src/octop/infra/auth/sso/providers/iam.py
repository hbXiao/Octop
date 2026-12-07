"""Enterprise unified-authentication (IAM) login adapter.

The provider speaks a non-standard OAuth2 dialect: no discovery document, no
``id_token``, and user attributes only come from a second call. Everything the
adapter needs lives in ``SsoProviderRow.extra`` so no schema change is needed.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from urllib.parse import urlencode

import httpx

from octop.infra.auth.sso.crypto import decrypt_secret
from octop.infra.db.repos.sso import SsoLoginStateRow, SsoProviderRow

if TYPE_CHECKING:
    from octop.infra.auth.sso.service import SsoService

IAM_CALLBACK_PATH = "/api/auth/iam/callback"
_AUTHORIZE_PATH = "/idp/oauth2/authorize"
_TOKEN_PATH = "/idp/oauth2/getToken"
_USERINFO_PATH = "/idp/oauth2/getUserInfo"
_PROBE_PATH = "/idp/CheckConnectServlet.do"

_GRANT_TYPE = "authorization_code"


def _origin(row: SsoProviderRow, key: str) -> str:
    value = row.extra.get(key)
    return str(value).strip().rstrip("/") if isinstance(value, str) else ""


def _text(value: object) -> str:
    return str(value).strip() if value is not None else ""


class IamAdapter:
    """Adapter for the enterprise IAM authorization-code flow."""

    kind = "iam"
    callback_path = IAM_CALLBACK_PATH
    default_scopes = ""

    def __init__(self, service: SsoService) -> None:
        self._service = service

    def is_configured(self, row: SsoProviderRow) -> bool:
        return bool(
            _origin(row, "front_origin")
            and _origin(row, "back_origin")
            and row.client_id.strip()
            and row.client_secret_enc is not None
        )

    def _client_secret(self, row: SsoProviderRow) -> str:
        if row.client_secret_enc is None:
            raise ValueError("IAM client secret is not configured")
        return decrypt_secret(self._service._services.secret_repo, row.client_secret_enc)

    def authorize_url(
        self,
        *,
        row: SsoProviderRow,
        state: str,
        nonce: str,
        code_challenge: str,
        redirect_uri: str,
    ) -> str:
        """Build the authorization URL. ``state``/PKCE are unused by this IdP."""
        query = urlencode(
            {
                "response_type": "code",
                "client_id": row.client_id,
                "redirect_uri": redirect_uri,
                "entityId": _origin(row, "entity_id") or row.client_id,
            }
        )
        return f"{_origin(row, 'front_origin')}{_AUTHORIZE_PATH}?{query}"

    def _get_token(self, row: SsoProviderRow, code: str) -> str:
        payload = {
            "client_id": row.client_id,
            "client_secret": self._client_secret(row),
            "code": code,
            "grant_type": _GRANT_TYPE,
        }
        with self._service._http_client() as client:
            response = client.post(
                f"{_origin(row, 'back_origin')}{_TOKEN_PATH}",
                data=payload,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            response.raise_for_status()
            body = response.json()
        token = body.get("access_token") if isinstance(body, dict) else None
        if not isinstance(token, str) or not token:
            raise ValueError("IAM token response has no access_token")
        return token

    def _get_user_info(self, row: SsoProviderRow, access_token: str) -> dict[str, Any]:
        params = {"access_token": access_token, "client_id": row.client_id}
        with self._service._http_client() as client:
            response = client.get(
                f"{_origin(row, 'back_origin')}{_USERINFO_PATH}", params=params
            )
            response.raise_for_status()
            body = response.json()
        if not isinstance(body, dict):
            raise ValueError("IAM userinfo response is not an object")
        return body

    def complete_login(
        self,
        code: str,
        *,
        row: SsoProviderRow,
        login_state: SsoLoginStateRow,
        redirect_uri: str,
    ) -> tuple[str, dict[str, Any]]:
        """Exchange ``code`` for a token, then read and normalise the profile.

        The IdP answers with camelCase fields (``uid``/``loginName``/``mail``/
        ``displayName``/``mobile``). Downstream code only understands standard
        OAuth claims, so translate here and keep the raw keys alongside.
        """
        access_token = self._get_token(row, code)
        raw = self._get_user_info(row, access_token)
        login_name = _text(raw.get("loginName"))
        if not login_name:
            raise ValueError("IAM userinfo has no loginName")
        subject = _text(raw.get("uid")) or login_name
        claims: dict[str, Any] = {
            **raw,
            "sub": subject,
            "preferred_username": login_name,
            "email": _text(raw.get("mail")) or None,
            "name": _text(raw.get("displayName")) or None,
            "phone_number": _text(raw.get("mobile")) or None,
        }
        return subject, claims

    def test_connection(self, row: SsoProviderRow) -> dict[str, bool | str]:
        try:
            with self._service._http_client() as client:
                response = client.post(f"{_origin(row, 'back_origin')}{_PROBE_PATH}")
                body = (response.text or "").strip()
        except httpx.HTTPError as exc:
            return {"ok": False, "detail": str(exc)}
        if response.status_code >= 400:
            return {"ok": False, "detail": f"HTTP {response.status_code}"}
        if body.upper() != "OK":
            return {"ok": False, "detail": f"probe returned {body[:80]!r}"}
        return {"ok": True, "detail": "IAM probe endpoint is reachable"}
