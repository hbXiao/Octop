"""Unified-authentication (IAM) browser callback and logout notification."""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response

from octop.api.common.public_base import resolve_public_base
from octop.api.deps import get_server
from octop.infra.auth.sm4 import Sm4Error, now_ms, parse_logout_param

logger = logging.getLogger(__name__)

router = APIRouter()

_LOGOUT_WINDOW_MS = 60_000


@router.get("/iam/callback", summary="IAM authorization-code callback")
async def iam_callback(
    request: Request,
    code: str | None = None,
    server: Any = Depends(get_server),
) -> RedirectResponse:
    """Finish an IAM login and hand a short-lived code to the dashboard."""
    result = await server.sso_service.handle_iam_callback(
        code=code or "",
        public_base=resolve_public_base(request),
    )
    return RedirectResponse(result.url, status_code=302)


@router.post("/iam/logout/notify", summary="IAM single-logout notification")
async def iam_logout_notify(request: Request, server: Any = Depends(get_server)) -> Response:
    """Consume the encrypted ``param`` and record the local logout.

    The endpoint is unauthenticated, so authenticity rests on the SM4 payload
    plus a 60-second freshness window. Every failure path returns 204 so the
    caller cannot probe for account existence.
    """
    raw = (await request.body()).decode("utf-8", "ignore")
    param = (parse_qs(raw).get("param") or [""])[0]
    if not param:
        return Response(status_code=204)

    service = server.sso_service
    try:
        key = service.iam_sm4_key()
        login_name, stamp_ms = parse_logout_param(param, key, service.iam_plain_charset())
    except (Sm4Error, ValueError):
        logger.info("IAM logout notification rejected: undecodable param")
        return Response(status_code=204)

    if abs(now_ms() - stamp_ms) > _LOGOUT_WINDOW_MS:
        logger.info("IAM logout notification rejected: stale timestamp")
        return Response(status_code=204)

    row = server.services.user_repo.get_by_username(login_name)
    if row is not None:
        server.services.audit_repo.write(actor=login_name, action="auth.iam.logout")
    return Response(status_code=204)
