"""Tests for the enterprise IAM dashboard SSO adapter."""

from __future__ import annotations

from unittest.mock import patch

import httpx
import pytest

from octop.config import OctopConfig
from octop.infra.auth.sso.crypto import encrypt_secret
from octop.infra.auth.sso.providers.iam import IamAdapter
from octop.infra.auth.sso.service import SsoService
from octop.infra.db.migrate import run_migrations
from octop.infra.db.pool import SqlitePool
from octop.infra.db.services import build_shared_services
from octop.infra.users.manager import UserManager
from octop.infra.utils.paths import PathLayout


@pytest.fixture
def service(tmp_path):
    paths = PathLayout(tmp_path / ".octop")
    paths.ensure_root()
    db = SqlitePool(paths.db)
    run_migrations(db)
    services = build_shared_services(db=db, paths=paths, config=OctopConfig())
    return SsoService(services, UserManager(services))


def _iam_row(service: SsoService):
    secret = encrypt_secret(service._services.secret_repo, "c" * 32)
    return service._services.sso_repo.upsert_by_kind(
        "iam",
        enabled=True,
        display_name="IAM",
        issuer="",
        client_id="sjztdnfwsit",
        client_secret_enc=secret,
        scopes="",
        dashboard_origin=None,
        extra={
            "front_origin": "https://iamin.example.com",
            "back_origin": "https://serveriamin.example.com/",
            "entity_id": "sjztdnfwsit",
        },
    )


def test_is_configured_requires_origins_and_secret(service: SsoService) -> None:
    adapter = IamAdapter(service)
    row = _iam_row(service)
    assert adapter.is_configured(row) is True
    assert adapter.is_configured(
        service._services.sso_repo.upsert_by_kind(
            "iam",
            enabled=True,
            display_name="IAM",
            issuer="",
            client_id="sjztdnfwsit",
            client_secret_enc=None,
            scopes="",
            dashboard_origin=None,
            extra={"front_origin": "https://iamin.example.com", "back_origin": ""},
        )
    ) is False


def test_authorize_url_has_no_state(service: SsoService) -> None:
    adapter = IamAdapter(service)
    row = _iam_row(service)
    url = adapter.authorize_url(
        row=row,
        state="ignored",
        nonce="ignored",
        code_challenge="ignored",
        redirect_uri="http://10.86.49.60:8088/api/auth/iam/callback",
    )
    assert url.startswith("https://iamin.example.com/idp/oauth2/authorize?")
    query = httpx.QueryParams(url.split("?", 1)[1])
    assert query["response_type"] == "code"
    assert query["client_id"] == "sjztdnfwsit"
    assert query["entityId"] == "sjztdnfwsit"
    assert query["redirect_uri"] == "http://10.86.49.60:8088/api/auth/iam/callback"
    assert "state" not in query


def test_complete_login_maps_iam_userinfo(service: SsoService) -> None:
    adapter = IamAdapter(service)
    row = _iam_row(service)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/getToken"):
            return httpx.Response(200, json={"access_token": "tok"})
        if request.url.path.endswith("/getUserInfo"):
            return httpx.Response(
                200,
                json={
                    "uid": "20221114142805402-2048-535433D09",
                    "mail": "2583291651@qq.com",
                    "displayName": "张峰",
                    "loginName": "zhangfeng",
                    "mobile": "18388887777",
                    "dept": "IT",
                },
            )
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    with patch.object(
        SsoService, "_http_client", staticmethod(lambda: httpx.Client(transport=transport))
    ):
        subject, claims = adapter.complete_login(
            "code-1",
            row=row,
            login_state=None,  # type: ignore[arg-type]
            redirect_uri="http://app/api/auth/iam/callback",
        )
    assert subject == "20221114142805402-2048-535433D09"
    assert claims["sub"] == subject
    assert claims["preferred_username"] == "zhangfeng"
    assert claims["email"] == "2583291651@qq.com"
    assert claims["name"] == "张峰"
    assert claims["phone_number"] == "18388887777"
    # Raw IdP keys survive so provider-specific data stays available.
    assert claims["loginName"] == "zhangfeng"
    assert claims["dept"] == "IT"


def test_complete_login_without_uid_falls_back_to_login_name(
    service: SsoService,
) -> None:
    adapter = IamAdapter(service)
    row = _iam_row(service)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/getToken"):
            return httpx.Response(200, json={"access_token": "tok"})
        return httpx.Response(200, json={"loginName": "zhangsan", "mail": "  "})

    transport = httpx.MockTransport(handler)
    with patch.object(
        SsoService, "_http_client", staticmethod(lambda: httpx.Client(transport=transport))
    ):
        subject, claims = adapter.complete_login(
            "code-1",
            row=row,
            login_state=None,  # type: ignore[arg-type]
            redirect_uri="http://app/cb",
        )
    assert subject == "zhangsan"
    assert claims["preferred_username"] == "zhangsan"
    # Blank optional fields become None rather than empty strings.
    assert claims["email"] is None
    assert claims["name"] is None


def test_complete_login_without_login_name_fails(service: SsoService) -> None:
    adapter = IamAdapter(service)
    row = _iam_row(service)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/getToken"):
            return httpx.Response(200, json={"access_token": "tok"})
        return httpx.Response(200, json={"userName": "zhangsan"})

    transport = httpx.MockTransport(handler)
    with (
        patch.object(
            SsoService,
            "_http_client",
            staticmethod(lambda: httpx.Client(transport=transport)),
        ),
        pytest.raises(ValueError),
    ):
        adapter.complete_login(
            "code-1",
            row=row,
            login_state=None,  # type: ignore[arg-type]
            redirect_uri="http://app/cb",
        )


def test_probe_accepts_ok_body(service: SsoService) -> None:
    adapter = IamAdapter(service)
    row = _iam_row(service)
    transport = httpx.MockTransport(lambda request: httpx.Response(200, text="OK"))
    with patch.object(
        SsoService, "_http_client", staticmethod(lambda: httpx.Client(transport=transport))
    ):
        assert adapter.test_connection(row)["ok"] is True
