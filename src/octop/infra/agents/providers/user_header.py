"""Shared rules for the ``X-Oa-User`` requester header.

Upstream model gateways use this header for per-user quota, audit and routing.
Only *custom* providers (i.e. the internal gateway) receive it; bundled presets
talk to their own vendors and keep the previous request shape.

The value is always the requester's login name. There is deliberately no
configuration knob anywhere: no setting, no ``extra_json`` key, no UI field.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)

# Header name the gateway expects. Not configurable by design.
USER_HEADER_NAME = "X-Oa-User"


def is_custom_provider(provider_name: str | None) -> bool:
    """True when *provider_name* is not one of the bundled presets."""
    from octop.infra.agents.providers.store import _preset_provider_keys  # noqa: PLC0415

    name = (provider_name or "").strip().lower()
    return bool(name) and name not in _preset_provider_keys()


def user_header_for_provider(provider_name: str | None) -> str | None:
    """Header name to stamp on this provider's requests, or ``None`` for presets."""
    return USER_HEADER_NAME if is_custom_provider(provider_name) else None


def stamp_user_header(
    headers: dict[str, str],
    provider_name: str | None,
    user_name: str | None,
) -> None:
    """Add the requester header in place unless an explicit value already exists.

    A static same-name header from ``extra_json.headers`` is authoritative and
    is never overwritten; header names are compared case-insensitively.
    """
    header_name = user_header_for_provider(provider_name)
    if not header_name or not (user_name or "").strip():
        return
    wanted = header_name.lower()
    if any(str(key).lower() == wanted for key in headers):
        return
    headers[header_name] = user_name.strip()


def username_for_user_id(user_repo: Any, user_id: int | None) -> str | None:
    """Look up a login name by internal user id; ``None`` when unknown."""
    if user_repo is None or not user_id:
        return None
    try:
        row = user_repo.get(int(user_id))
    except Exception:  # pragma: no cover - repo failures must not break a turn
        logger.warning("username lookup failed for user %s", user_id, exc_info=True)
        return None
    username = getattr(row, "username", None) if row is not None else None
    if isinstance(username, str):
        name = username.strip()
        return name or None
    return None


__all__ = [
    "USER_HEADER_NAME",
    "is_custom_provider",
    "user_header_for_provider",
    "stamp_user_header",
    "username_for_user_id",
]
