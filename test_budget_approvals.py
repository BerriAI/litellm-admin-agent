import base64
import json
from types import SimpleNamespace

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from litellm_admin_agent.auth import AccessDenied, Principal
from litellm_admin_agent.budget_approvals import BudgetApprovalHandler


def _settings(**overrides):
    defaults = {
        "service_token": "a" * 32,
        "workspace": "T_WORKSPACE",
        "gateway_url": "https://gateway.example.com",
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


class FakeSlackClient:
    def __init__(self):
        self.posted = []
        self.updated = []
        self.uploaded = []

    async def chat_postMessage(self, **kwargs):
        self.posted.append(kwargs)
        return {"ok": True, "channel": kwargs["channel"], "ts": "1730000000.000100"}

    async def files_upload_v2(self, **kwargs):
        self.uploaded.append(kwargs)
        return {"ok": True}

    async def chat_update(self, **kwargs):
        self.updated.append(kwargs)
        return {"ok": True}


class FakeConnection:
    def __init__(self, user_id: str, credential: str):
        self.user_id = user_id
        self.credential = credential


class FakeConnections:
    def __init__(self, mapping):
        self.mapping = mapping

    def get(self, slack_user: str):
        return self.mapping[slack_user]


class FakeAuthorizer:
    def __init__(self, principal: Principal):
        self.principal = principal

    async def require_slack_admin(self, slack_user, slack_client, credential):
        return self.principal


class FakeResponse:
    def __init__(self, status_code: int = 200):
        self.status_code = status_code


class FakeHttpClient:
    def __init__(self, status_code: int = 200):
        self.calls = []
        self.status_code = status_code

    async def post(self, url, *, headers=None, json=None, timeout=None):
        self.calls.append((url, headers, json))
        return FakeResponse(self.status_code)


@pytest.mark.asyncio
async def test_deliver_card_verifies_service_token_and_posts_to_slack():
    config = _settings(service_token="a" * 32)
    slack = FakeSlackClient()
    handler = BudgetApprovalHandler(config, None, None, slack, FakeHttpClient())
    app = web.Application()
    handler.add_routes(app)

    async with TestClient(TestServer(app)) as client:
        unauth = await client.post("/internal/liteadmin/budget-approvals", json={"channel": "C123", "payload": {}})
        assert unauth.status == 401

        fake_png = b"\x89PNG\r\n\x1a\nfake"
        ok = await client.post(
            "/internal/liteadmin/budget-approvals",
            headers={"X-LiteLLM-Admin-Agent-Token": config.service_token},
            json={
                "channel": "C_TEAM_LEADS",
                "request_id": "req-1",
                "chart_png_base64": base64.b64encode(fake_png).decode("ascii"),
                "payload": {
                    "text": "Budget Approval",
                    "blocks": [
                        {"type": "section"},
                        {"type": "image", "image_url": "http://localhost:4000/chart.png", "alt_text": "chart"},
                    ],
                },
            },
        )
        assert ok.status == 200
        body = await ok.json()
        assert body == {"ok": True, "channel": "C_TEAM_LEADS", "ts": "1730000000.000100", "chart_uploaded": True}
        assert len(slack.posted) == 1
        assert slack.posted[0]["channel"] == "C_TEAM_LEADS"
        assert [b["type"] for b in slack.posted[0]["blocks"]] == ["section"]
        assert len(slack.uploaded) == 1
        assert slack.uploaded[0]["content"] == fake_png
        assert slack.uploaded[0]["thread_ts"] == "1730000000.000100"


@pytest.mark.asyncio
async def test_handle_interaction_approves_with_admin_credential_and_updates_card():
    config = _settings(workspace="T_WORKSPACE", gateway_url="https://gateway.example.com")
    slack = FakeSlackClient()
    http_client = FakeHttpClient(status_code=200)
    principal = Principal(user_id="user-1", email="sarah@example.com", source="slack", external_id="U_LEAD")
    connections = FakeConnections({"U_LEAD": FakeConnection("user-1", "litellm-admin-cred")})
    handler = BudgetApprovalHandler(config, FakeAuthorizer(principal), connections, slack, http_client)

    result = await handler.handle_interaction(
        {
            "team": {"id": "T_WORKSPACE"},
            "user": {"id": "U_LEAD"},
            "channel": {"id": "C_TEAM_LEADS"},
            "message": {"ts": "1730000000.000100"},
            "actions": [
                {
                    "action_id": "budget_approval_approve_50pct",
                    "value": json.dumps({"request_id": "req-42", "new_max_budget": 150.0}),
                }
            ],
        }
    )

    assert result == {
        "status": "approved",
        "request_id": "req-42",
        "reviewed_by": "sarah@example.com (slack:U_LEAD)",
    }
    assert len(http_client.calls) == 1
    url, headers, body = http_client.calls[0]
    assert url == "https://gateway.example.com/management/v1/budget_increase_requests/req-42/approve"
    assert headers == {"Authorization": "Bearer litellm-admin-cred"}
    assert body == {"new_max_budget": 150.0}
    assert len(slack.updated) == 1
    assert slack.updated[0]["channel"] == "C_TEAM_LEADS"
    assert slack.updated[0]["ts"] == "1730000000.000100"


@pytest.mark.asyncio
async def test_handle_interaction_rejects_wrong_or_missing_workspace():
    config = _settings(workspace="T_WORKSPACE")
    handler = BudgetApprovalHandler(config, None, None, FakeSlackClient(), FakeHttpClient())
    with pytest.raises(AccessDenied):
        await handler.handle_interaction({"team": {"id": "T_OTHER"}, "user": {"id": "U_LEAD"}, "actions": []})
    with pytest.raises(AccessDenied):
        await handler.handle_interaction({"user": {"id": "U_LEAD"}, "actions": []})


@pytest.mark.asyncio
async def test_handle_interaction_rejects_path_traversal_request_id():
    config = _settings(workspace="T_WORKSPACE")
    handler = BudgetApprovalHandler(config, None, None, FakeSlackClient(), FakeHttpClient())
    with pytest.raises(ValueError, match="Invalid request_id"):
        await handler.handle_interaction(
            {
                "team": {"id": "T_WORKSPACE"},
                "user": {"id": "U_LEAD"},
                "actions": [
                    {
                        "action_id": "budget_approval_approve_50pct",
                        "value": json.dumps({"request_id": "../../key/delete", "new_max_budget": 150.0}),
                    }
                ],
            }
        )


@pytest.mark.asyncio
async def test_receive_slack_interaction_verifies_hmac_signature():
    import hashlib
    import hmac
    import time

    secret = "signing-secret-for-test"
    config = _settings(workspace="T_WORKSPACE", slack_signing_secret=secret)
    slack = FakeSlackClient()
    http_client = FakeHttpClient(status_code=200)
    principal = Principal(user_id="user-1", email="sarah@example.com", source="slack", external_id="U_LEAD")
    connections = FakeConnections({"U_LEAD": FakeConnection("user-1", "litellm-admin-cred")})
    handler = BudgetApprovalHandler(config, FakeAuthorizer(principal), connections, slack, http_client)
    app = web.Application()
    handler.add_routes(app)

    payload_bytes = json.dumps(
        {
            "team": {"id": "T_WORKSPACE"},
            "user": {"id": "U_LEAD"},
            "channel": {"id": "C_TEAM_LEADS"},
            "message": {"ts": "1730000000.000100"},
            "actions": [
                {
                    "action_id": "budget_approval_approve_2x",
                    "value": json.dumps({"request_id": "req-99", "new_max_budget": 200.0}),
                }
            ],
        }
    ).encode("utf-8")
    ts = str(int(time.time()))
    sig = "v0=" + hmac.new(secret.encode(), f"v0:{ts}:{payload_bytes.decode()}".encode(), hashlib.sha256).hexdigest()

    async with TestClient(TestServer(app)) as client:
        bad = await client.post("/slack/interactions", data=payload_bytes, headers={"X-Slack-Request-Timestamp": ts, "X-Slack-Signature": "v0=bad"})
        assert bad.status == 401

        ok = await client.post(
            "/slack/interactions",
            data=payload_bytes,
            headers={
                "Content-Type": "application/json",
                "X-Slack-Request-Timestamp": ts,
                "X-Slack-Signature": sig,
            },
        )
        assert ok.status == 200
        body = await ok.json()
        assert body["status"] == "approved"
        assert body["request_id"] == "req-99"


@pytest.mark.asyncio
async def test_receive_slack_interaction_returns_403_when_admin_has_no_connection():
    import hashlib
    import hmac
    import time

    from litellm_admin_agent.connections import ConnectionRequired

    class DisconnectedConnections:
        def get(self, slack_user: str):
            raise ConnectionRequired()

    secret = "signing-secret-for-test"
    config = _settings(workspace="T_WORKSPACE", slack_signing_secret=secret)
    http_client = FakeHttpClient(status_code=200)
    principal = Principal(user_id="user-1", email="sarah@example.com", source="slack", external_id="U_LEAD")
    handler = BudgetApprovalHandler(config, FakeAuthorizer(principal), DisconnectedConnections(), FakeSlackClient(), http_client)
    app = web.Application()
    handler.add_routes(app)

    payload_bytes = json.dumps(
        {
            "team": {"id": "T_WORKSPACE"},
            "user": {"id": "U_LEAD"},
            "actions": [
                {
                    "action_id": "budget_approval_reject",
                    "value": json.dumps({"request_id": "req-99"}),
                }
            ],
        }
    ).encode("utf-8")
    ts = str(int(time.time()))
    sig = "v0=" + hmac.new(secret.encode(), f"v0:{ts}:{payload_bytes.decode()}".encode(), hashlib.sha256).hexdigest()

    async with TestClient(TestServer(app)) as client:
        response = await client.post(
            "/slack/interactions",
            data=payload_bytes,
            headers={
                "Content-Type": "application/json",
                "X-Slack-Request-Timestamp": ts,
                "X-Slack-Signature": sig,
            },
        )
        assert response.status == 403
        assert "connect" in (await response.text()).lower()
    assert http_client.calls == []
