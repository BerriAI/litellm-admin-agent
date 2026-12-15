"""Virtual-key budget approval card delivery and interactive actions for LiteAdmin Slackbot."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import math
import re
import time
from typing import Any
from urllib.parse import parse_qs

from aiohttp import web

from litellm_admin_agent.auth import AccessDenied, AuthorizationUnavailable
from litellm_admin_agent.connections import ConnectionRequired

_APPROVE_ACTIONS = frozenset({"budget_approval_approve_50pct", "budget_approval_approve_2x"})
_DENY_ACTIONS = frozenset({"budget_approval_reject"})
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_MAX_SLACK_TIMESTAMP_AGE_SECS = 300


def _format_usd(amount: float) -> str:
    if amount >= 1.0:
        return f"${amount:,.2f}"
    if amount >= 0.01:
        return f"${amount:.4f}"
    return f"${amount:.6f}"


def _verify_slack_signature(
    *,
    signing_secret: str,
    timestamp: str,
    raw_body: bytes,
    signature: str,
) -> bool:
    if not signing_secret or not timestamp or not signature:
        return False
    try:
        ts_int = int(timestamp)
    except ValueError:
        return False
    if abs(int(time.time()) - ts_int) > _MAX_SLACK_TIMESTAMP_AGE_SECS:
        return False
    basestring = f"v0:{timestamp}:{raw_body.decode('utf-8', errors='replace')}".encode()
    digest = "v0=" + hmac.new(signing_secret.encode(), basestring, hashlib.sha256).hexdigest()
    return hmac.compare_digest(digest, signature)


def _parse_action_value(raw: Any) -> tuple[str, float | None]:
    if not isinstance(raw, str) or not raw:
        raise ValueError("Missing action value")
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid action JSON") from exc
    if not isinstance(parsed, dict):
        raise ValueError("Invalid action value")
    request_id = parsed.get("request_id")
    if not isinstance(request_id, str) or not _SAFE_REQUEST_ID_RE.match(request_id.strip()):
        raise ValueError("Invalid request_id")
    raw_budget = parsed.get("new_max_budget")
    new_max_budget: float | None = None
    if raw_budget is not None:
        try:
            new_max_budget = float(raw_budget)
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid new_max_budget") from exc
        if not math.isfinite(new_max_budget) or new_max_budget <= 0:
            raise ValueError("new_max_budget must be finite and positive")
    return request_id.strip(), new_max_budget


def _resolved_blocks(*, action_label: str, request_id: str, reviewer: str, new_max_budget: float | None) -> list[dict[str, Any]]:
    detail = (
        f"{action_label} · Cap updated to {_format_usd(new_max_budget)}"
        if new_max_budget is not None
        else action_label
    )
    return [
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Budget Approval Resolved* · {detail}\nReviewed by `{reviewer}` · Logged to LiteLLM Audit Log",
            },
        },
        {
            "type": "context",
            "elements": [
                {"type": "mrkdwn", "text": f"LiteLLM Admin · Request `{request_id}`"},
            ],
        },
    ]


class BudgetApprovalHandler:
    """Delivers gateway budget approval cards through LiteAdmin's Slack bot and executes admin clicks."""

    def __init__(self, settings, authorizer, connections, slack_client, http_client):
        self.settings = settings
        self.authorizer = authorizer
        self.connections = connections
        self.slack_client = slack_client
        self.http_client = http_client

    def add_routes(self, app: web.Application) -> None:
        app.router.add_post("/internal/liteadmin/budget-approvals", self.deliver_card)
        app.router.add_post("/slack/interactions", self.receive_slack_interaction)

    def _require_service_token(self, request: web.Request) -> None:
        supplied = request.headers.get("X-LiteLLM-Admin-Agent-Token", "")
        expected = self.settings.service_token
        if not expected or not hmac.compare_digest(supplied.encode(), expected.encode()):
            raise web.HTTPUnauthorized()

    async def deliver_card(self, request: web.Request) -> web.Response:
        self._require_service_token(request)
        if self.slack_client is None:
            raise web.HTTPServiceUnavailable(text="Slack client is not configured")
        try:
            body = await request.json()
        except (ValueError, UnicodeError):
            raise web.HTTPBadRequest(text="Invalid JSON") from None
        if not isinstance(body, dict):
            raise web.HTTPBadRequest(text="Expected JSON object")
        channel = body.get("channel")
        payload = body.get("payload")
        raw_req_id = body.get("request_id")
        request_id = raw_req_id.strip() if isinstance(raw_req_id, str) and _SAFE_REQUEST_ID_RE.match(raw_req_id.strip()) else "approval"
        chart_png_base64 = body.get("chart_png_base64")
        if not isinstance(channel, str) or not channel.strip() or not isinstance(payload, dict):
            raise web.HTTPBadRequest(text="channel and payload are required")
        text = payload.get("text") if isinstance(payload.get("text"), str) else "Budget approval requested"
        raw_blocks = payload.get("blocks") if isinstance(payload.get("blocks"), list) else None
        chart_bytes: bytes | None = None
        if isinstance(chart_png_base64, str) and chart_png_base64.strip():
            try:
                chart_bytes = base64.b64decode(chart_png_base64, validate=True)
            except (ValueError, TypeError):
                chart_bytes = None
        blocks = (
            [b for b in raw_blocks if not (isinstance(b, dict) and b.get("type") == "image")]
            if chart_bytes and raw_blocks is not None
            else raw_blocks
        )
        try:
            result = await self.slack_client.chat_postMessage(
                channel=channel.strip(),
                text=text,
                blocks=blocks,
                unfurl_links=False,
                unfurl_media=False,
            )
        except Exception as exc:
            logging.warning("Budget approval card post failed (%s)", type(exc).__name__)
            raise web.HTTPBadGateway(text="Failed to deliver Slack card") from None
        if isinstance(result, dict) and result.get("ok") is False:
            logging.warning("Slack chat_postMessage returned error: %s", result.get("error"))
            raise web.HTTPBadGateway(text="Slack rejected card delivery")
        posted_channel = result.get("channel") or channel.strip()
        posted_ts = result.get("ts")
        chart_uploaded = False
        if chart_bytes and hasattr(self.slack_client, "files_upload_v2"):
            try:
                await self.slack_client.files_upload_v2(
                    channel=posted_channel,
                    thread_ts=posted_ts,
                    content=chart_bytes,
                    filename=f"budget-usage-{request_id[:8]}.png",
                    title="Virtual Key Usage Chart",
                )
                chart_uploaded = True
            except Exception as exc:
                logging.warning("Budget approval chart upload failed (%s)", type(exc).__name__)
        return web.json_response(
            {"ok": True, "channel": posted_channel, "ts": posted_ts, "chart_uploaded": chart_uploaded},
            headers={"Cache-Control": "no-store"},
        )

    async def receive_slack_interaction(self, request: web.Request) -> web.Response:
        """HTTP interactivity endpoint verified with SLACK_SIGNING_SECRET."""
        signing_secret = getattr(self.settings, "slack_signing_secret", "") or ""
        if not signing_secret:
            raise web.HTTPServiceUnavailable(text="Slack signing secret is not configured")
        raw_body = await request.read()
        if not _verify_slack_signature(
            signing_secret=signing_secret,
            timestamp=request.headers.get("X-Slack-Request-Timestamp", ""),
            raw_body=raw_body,
            signature=request.headers.get("X-Slack-Signature", ""),
        ):
            raise web.HTTPUnauthorized(text="Invalid Slack signature")
        content_type = request.headers.get("Content-Type", "")
        try:
            if "application/x-www-form-urlencoded" in content_type:
                form = parse_qs(raw_body.decode("utf-8"))
                payload_values = form.get("payload", [])
                if not payload_values:
                    raise web.HTTPBadRequest(text="Missing payload field")
                payload = json.loads(payload_values[0])
            else:
                payload = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeError):
            raise web.HTTPBadRequest(text="Invalid interaction payload") from None
        if not isinstance(payload, dict):
            raise web.HTTPBadRequest(text="Expected JSON object")
        try:
            result = await self.handle_interaction(payload)
        except AccessDenied:
            raise web.HTTPForbidden(text="Admin verification failed") from None
        except ConnectionRequired:
            raise web.HTTPForbidden(text="Connect your LiteLLM account in Slack, then try again") from None
        except AuthorizationUnavailable:
            raise web.HTTPBadGateway(text="Gateway rejected budget approval decision") from None
        except ValueError:
            raise web.HTTPBadRequest(text="Invalid budget approval action") from None
        return web.json_response(result, headers={"Cache-Control": "no-store"})

    async def handle_interaction(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Handle an interactive Slack block_actions payload using the clicking admin's connected credential."""
        team_id = (payload.get("team") or {}).get("id") if isinstance(payload.get("team"), dict) else None
        if not self.settings.workspace or team_id != self.settings.workspace:
            raise AccessDenied()
        user_obj = payload.get("user") if isinstance(payload.get("user"), dict) else {}
        slack_user = user_obj.get("id")
        if not isinstance(slack_user, str) or not slack_user:
            raise AccessDenied()
        actions = payload.get("actions")
        if not isinstance(actions, list) or not actions or not isinstance(actions[0], dict):
            raise ValueError("Missing Slack action")
        action = actions[0]
        action_id = action.get("action_id")
        if action_id not in _APPROVE_ACTIONS and action_id not in _DENY_ACTIONS:
            raise ValueError(f"Unsupported budget approval action: {action_id}")
        request_id, new_max_budget = _parse_action_value(action.get("value"))

        connection = self.connections.get(slack_user)
        principal = await self.authorizer.require_slack_admin(slack_user, self.slack_client, connection.credential)
        if principal.user_id != connection.user_id:
            raise AccessDenied()

        reviewer = f"{principal.email} (slack:{slack_user})"
        is_approve = action_id in _APPROVE_ACTIONS
        endpoint = "approve" if is_approve else "deny"
        gateway_url = self.settings.gateway_url.rstrip("/")
        request_body: dict[str, Any] = {}
        if is_approve and new_max_budget is not None:
            request_body["new_max_budget"] = new_max_budget
        elif not is_approve:
            request_body["reason"] = f"Denied in Slack by {reviewer}"

        response = await self.http_client.post(
            f"{gateway_url}/management/v1/budget_increase_requests/{request_id}/{endpoint}",
            headers={"Authorization": f"Bearer {connection.credential}"},
            json=request_body,
            timeout=15,
        )
        if response.status_code >= 400:
            logging.warning("Gateway budget approval %s failed with HTTP %s", endpoint, response.status_code)
            raise AuthorizationUnavailable(f"Gateway rejected decision ({response.status_code})")

        action_label = "Approved" if is_approve else "Denied"
        blocks = _resolved_blocks(
            action_label=action_label,
            request_id=request_id,
            reviewer=reviewer,
            new_max_budget=new_max_budget if is_approve else None,
        )
        channel_id = (payload.get("channel") or {}).get("id") if isinstance(payload.get("channel"), dict) else None
        message_ts = (payload.get("message") or {}).get("ts") if isinstance(payload.get("message"), dict) else None
        if self.slack_client is not None and isinstance(channel_id, str) and isinstance(message_ts, str):
            await self.slack_client.chat_update(
                channel=channel_id,
                ts=message_ts,
                text=f"Budget Approval {action_label} by {reviewer}",
                blocks=blocks,
            )
        return {"status": "approved" if is_approve else "rejected", "request_id": request_id, "reviewed_by": reviewer}
