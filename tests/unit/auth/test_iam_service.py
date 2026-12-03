"""Tests for IAM wiring inside SsoService (config, login start, logout URL)."""

from __future__ import annotations

from unittest.mock import patch

import httpx
import pytest

from octop.config import OctopConfig
from octop.infra.auth.sso.service import SsoService
from octop.infra.db.migrate import run_migrations
from octop.infra.db.pool import SqlitePool
from octop.infra.db.services import build_shared_services
from octop.infra.users.manager import UserManager
from octop.infra.utils.paths import PathLayout

_APP = "http://10.86.49.60:8088"


@pytest.fixture
def service(tmp_path):
    paths = PathLayout(tmp_path / ".octop")
    paths.ensure_root()
    db = SqlitePool(paths.db)
    run_migrations(db)
    services = build_shared_services(db=db, paths=paths, config=OctopConfig())
    return SsoService(services, UserManager(services))


def _configure(service: SsoService, *, enabled: bool = True) -> None:
    service.put_config_for_kind(
        "iam",
        {
            "enabled": enabled,
            "display_name": "统一认证",
            "client_id": "sjztdnfwsit",
            "client_secret": "f" * 32,
            "extra": {
                "front_origin": "https://iamin.example.com/",
                "back_origin": "https://serveriamin.example.com",
                "entity_id": "sjztdnfwsit",
                "sm4_key": "123456789123456q",
            },
        },
    )


def test_put_config_stores_extra_and_hides_sm4_key(service: SsoService) -> None:
    _configure(service)
    provider = service._services.sso_repo.get_by_kind("iam")
    assert provider is not None
    assert provider.display_name == "统一认证"
    assert provider.extra["front_origin"] == "https://iamin.example.com"
    assert provider.extra["has_sm4_key"] is True
    assert "sm4_key" not in provider.extra
    assert service.iam_sm4_key() == "123456789123456q"
    assert service.iam_plain_charset() == "utf-8"


def test_put_config_drops_retired_keys(service: SsoService) -> None:
    _configure(service)
    service.put_config_for_kind(
        "iam",
        {
            "enabled": True,
            "client_id": "sjztdnfwsit",
            "extra": {
                "plain_charset": "gbk",
                "default_role": "admin",
                "username_claim": "userName",
                "auto_provision": False,
                "revoke_on_logout": True,
            },
        },
    )
    provider = service._services.sso_repo.get_by_kind("iam")
    assert provider is not None
    for retired in (
        "plain_charset",
        "default_role",
        "username_claim",
        "auto_provision",
        "revoke_on_logout",
    ):
        assert retired not in provider.extra


def test_put_config_rejects_bad_sm4_key(service: SsoService) -> None:
    with pytest.raises(ValueError):
        service.put_config_for_kind(
            "iam",
            {"enabled": False, "client_id": "x", "extra": {"sm4_key": "short"}},
        )


def test_put_config_rejects_relative_origin(service: SsoService) -> None:
    with pytest.raises(ValueError):
        service.put_config_for_kind(
            "iam", {"enabled": False, "client_id": "x", "extra": {"front_origin": "iam"}}
        )


def test_start_login_returns_stateless_url(service: SsoService) -> None:
    _configure(service)
    with patch.object(service._user_manager, "count", return_value=1):
        started = service.start_login_for_kind(
            "iam", redirect_after="/dashboard", public_base=_APP
        )
    assert started["state"] == ""
    query = httpx.QueryParams(started["authorization_url"].split("?", 1)[1])
    assert query["redirect_uri"] == f"{_APP}/api/auth/iam/callback"
    assert "state" not in query


def test_logout_url_uses_idp_single_logout(service: SsoService) -> None:
    _configure(service)
    with patch.object(service._user_manager, "count", return_value=1):
        payload = service.logout_url_for_kind("iam", public_base=_APP)
    url = payload["logout_url"]
    assert url.startswith("https://iamin.example.com/idp/profile/OAUTH2/Redirect/GLO?")
    query = httpx.QueryParams(url.split("?", 1)[1])
    assert query["redirctToUrl"] == _APP
    assert query["redirectToLogin"] == "true"
    assert query["entityId"] == "sjztdnfwsit"


def test_logout_url_requires_enabled_provider(service: SsoService) -> None:
    _configure(service, enabled=False)
    with pytest.raises(ValueError):
        service.logout_url_for_kind("iam", public_base=_APP)


@pytest.mark.asyncio
async def test_handle_iam_callback_reports_disabled(service: SsoService) -> None:
    _configure(service, enabled=False)
    result = await service.handle_iam_callback(code="abc", public_base=_APP)
    assert "oidc_error=disabled" in result.url


@pytest.mark.asyncio
async def test_handle_iam_callback_exchanges_and_redirects(service: SsoService) -> None:
    _configure(service)
    provider = service._services.sso_repo.get_by_kind("iam")
    assert provider is not None

    class _User:
        id = 7
        username = "zhangsan"
        role = "user"
        display_name = None
        locale = "zh"
        has_password = False

    async def fake_resolve(**kwargs):
        return _User()

    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"access_token": "tok"}
            if request.url.path.endswith("/getToken")
            else {"loginName": "zhangsan"},
        )
    )
    with patch.object(service._user_manager, "count", return_value=1), patch.object(
        SsoService, "_http_client", staticmethod(lambda: httpx.Client(transport=transport))
    ), patch.object(
        service._user_manager, "resolve_or_create_sso_user", side_effect=fake_resolve
    ):
        result = await service.handle_iam_callback(code="code-1", public_base=_APP)

    assert result.url.startswith(f"{_APP}/login/oidc/complete#")
    code = httpx.QueryParams(result.url.split("#", 1)[1])["code"]
    with patch.object(service._user_manager, "get_by_id", return_value=_User()):
        user = await service.exchange_login_code(code)
    assert user.id == 7
