"""Unit tests for the ``X-Oa-User`` requester header on custom providers."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import httpx
import pytest

from octop.infra.agents.providers import probe as probe_module
from octop.infra.agents.providers.probe import (
    _has_embedding,
    _probe_http_endpoint,
    fetch_openai_compatible_models,
)
from octop.infra.agents.providers.user_header import (
    USER_HEADER_NAME,
    is_custom_provider,
    user_header_for_provider,
    username_for_user_id,
)


def _row(name: str, *, base_url: str = "https://gw.example.com/v1") -> Any:
    return SimpleNamespace(
        name=name,
        kind="openai",
        base_url=base_url,
        api_key="sk-test",
        extra_json=None,
        get_models=lambda: [{"id": "m-1"}],
    )


def _client_factory(handler):
    """Patch ``httpx`` clients inside a module with a MockTransport-backed one."""
    real_async = httpx.AsyncClient
    real_sync = httpx.Client

    def _async(**kwargs: Any) -> httpx.AsyncClient:
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_async(**kwargs)

    def _sync(**kwargs: Any) -> httpx.Client:
        kwargs["transport"] = httpx.MockTransport(handler)
        return real_sync(**kwargs)

    return _async, _sync


class TestProviderClassification:
    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            ("deepseek", False),
            ("openai", False),
            ("internal-gateway", True),
            ("", False),
            (None, False),
        ],
    )
    def test_is_custom_provider(self, name: str | None, expected: bool) -> None:
        assert is_custom_provider(name) is expected

    def test_header_only_for_custom(self) -> None:
        assert user_header_for_provider("my-gateway") == USER_HEADER_NAME
        assert user_header_for_provider("deepseek") is None


class TestUsernameLookup:
    def test_missing_repo_or_id_returns_none(self) -> None:
        assert username_for_user_id(None, 7) is None
        assert username_for_user_id(object(), None) is None

    def test_reads_and_strips_username(self) -> None:
        repo = SimpleNamespace(get=lambda _uid: SimpleNamespace(username="  alice "))
        assert username_for_user_id(repo, 7) == "alice"

    def test_blank_username_is_none(self) -> None:
        repo = SimpleNamespace(get=lambda _uid: SimpleNamespace(username="   "))
        assert username_for_user_id(repo, 7) is None

    def test_unknown_user_is_none(self) -> None:
        repo = SimpleNamespace(get=lambda _uid: None)
        assert username_for_user_id(repo, 7) is None

    def test_repo_failure_does_not_raise(self) -> None:
        def _boom(_uid):
            raise RuntimeError("db down")

        assert username_for_user_id(SimpleNamespace(get=_boom), 7) is None


class TestHarnessRequestCarriesRequester:
    def test_user_name_lands_in_configurable(self) -> None:
        from octop.infra.gateway.process.harness_request import build_harness_request

        payload = build_harness_request(
            thread_id="t-1",
            user_id=7,
            user_name="alice",
            source="dashboard",
            text="hi",
        )
        assert payload["configurable"].get("user_name") == "alice"

    def test_no_user_name_leaves_key_absent(self) -> None:
        from octop.infra.gateway.process.harness_request import build_harness_request

        payload = build_harness_request(
            thread_id="t-1", user_id=7, source="dashboard", text="hi"
        )
        assert "user_name" not in (payload.get("configurable") or {})


class TestProbeHttpHeaders:
    def test_embedding_probe_sends_user_header_for_custom_provider(self) -> None:
        seen: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen.update(dict(request.headers))
            return httpx.Response(200, json={"data": [{"embedding": [0.1, 0.2]}]})

        async_client, _sync_client = _client_factory(handler)
        with patch.object(probe_module.httpx, "AsyncClient", async_client):
            import asyncio

            result = asyncio.run(
                _probe_http_endpoint(
                    _row("internal-gateway"),
                    endpoint="embeddings",
                    body={"model": "m-1", "input": ["ping"]},
                    validates=_has_embedding,
                    expected="no embedding",
                    locale="en",
                    user_name="alice",
                )
            )

        assert result["ok"] is True
        assert seen.get(USER_HEADER_NAME.lower()) == "alice"

    def test_embedding_probe_skips_header_for_preset(self) -> None:
        seen: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen.update(dict(request.headers))
            return httpx.Response(200, json={"data": [{"embedding": [0.1]}]})

        async_client, _sync_client = _client_factory(handler)
        with patch.object(probe_module.httpx, "AsyncClient", async_client):
            import asyncio

            asyncio.run(
                _probe_http_endpoint(
                    _row("deepseek", base_url="https://api.deepseek.com/v1"),
                    endpoint="embeddings",
                    body={"model": "m-1", "input": ["ping"]},
                    validates=_has_embedding,
                    expected="no embedding",
                    locale="en",
                    user_name="alice",
                )
            )

        assert USER_HEADER_NAME.lower() not in seen

    def test_fetch_models_sends_user_header_for_custom_provider(self) -> None:
        seen: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen.update(dict(request.headers))
            return httpx.Response(200, json={"data": [{"id": "m-1"}]})

        async_client, _sync_client = _client_factory(handler)
        with patch.object(probe_module.httpx, "AsyncClient", async_client):
            import asyncio

            result = asyncio.run(
                fetch_openai_compatible_models(
                    base_url="https://gw.example.com/v1",
                    api_key="sk-test",
                    provider_name="internal-gateway",
                    user_name="alice",
                )
            )

        assert result["ok"] is True
        assert seen.get(USER_HEADER_NAME.lower()) == "alice"

    def test_static_header_wins_over_user_header(self) -> None:
        seen: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen.update(dict(request.headers))
            return httpx.Response(200, json={"data": [{"id": "m-1"}]})

        async_client, _sync_client = _client_factory(handler)
        with patch.object(probe_module.httpx, "AsyncClient", async_client):
            import asyncio

            asyncio.run(
                fetch_openai_compatible_models(
                    base_url="https://gw.example.com/v1",
                    api_key="sk-test",
                    provider_name="internal-gateway",
                    extra_headers={"X-Oa-User": "pinned"},
                    user_name="alice",
                )
            )

        assert seen.get(USER_HEADER_NAME.lower()) == "pinned"


class TestKnowledgeOutbound:
    def _services(self, provider_name: str, base_url: str) -> Any:
        provider = SimpleNamespace(
            name=provider_name,
            base_url=base_url,
            api_key="sk-test",
            extra_json=None,
        )
        settings = {
            "knowledge_embedding_backend": "remote",
            "knowledge_embedding_model": "m-1",
            "knowledge_embedding_provider_id": "3",
        }
        return SimpleNamespace(
            settings_repo=SimpleNamespace(get=lambda key: settings.get(key)),
            provider_repo=SimpleNamespace(get=lambda pid: provider),
        )

    def test_embedding_request_sends_user_header_for_custom_provider(self) -> None:
        from octop.infra.knowledge import embed as embed_module

        seen: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen.update(dict(request.headers))
            return httpx.Response(200, json={"data": [{"index": 0, "embedding": [0.5]}]})

        _async_client, sync_client = _client_factory(handler)
        with patch.object(embed_module.httpx, "Client", sync_client):
            vectors = embed_module.embed_knowledge_texts(
                self._services("internal-gateway", "https://gw.example.com/v1"),
                ["hello"],
                user_name="alice",
            )

        assert vectors == [[0.5]]
        assert seen.get(USER_HEADER_NAME.lower()) == "alice"

    def test_embedding_request_omits_header_when_user_unknown(self) -> None:
        from octop.infra.knowledge import embed as embed_module

        seen: dict[str, Any] = {}

        def handler(request: httpx.Request) -> httpx.Response:
            seen.update(dict(request.headers))
            return httpx.Response(200, json={"data": [{"index": 0, "embedding": [0.5]}]})

        _async_client, sync_client = _client_factory(handler)
        with patch.object(embed_module.httpx, "Client", sync_client):
            embed_module.embed_knowledge_texts(
                self._services("internal-gateway", "https://gw.example.com/v1"),
                ["hello"],
            )

        assert USER_HEADER_NAME.lower() not in seen
