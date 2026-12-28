"""AI Gateway control plane in Test mode — wave-3 row 3-87 (sdk/PARITY.md §11).

Gateways, agents, agent tokens and the firewall/PII policies are not
partitioned by mode on the server: each tenant has ONE copy, the one Live
traffic uses. So a Test-mode credential reads them and is refused
``403 ai_gateway_live_only`` on every write. MCP servers ARE partitioned, so
their writes still answer.

The SDK needs no code for this — the mapper keys on STATUS (PARITY §16) — so
this pins what a caller sees: a ``PermissionDeniedError`` carrying the code and
the request id, not retried, while a read through the same client still
unwraps the real ``{data, meta}`` envelope.
"""

from __future__ import annotations

import re

import httpx
import pytest

from knoxcall import KnoxCallAsync, PermissionDeniedError
from knoxcall.auth.bootstrap import AccessToken

_LIVE_ONLY = {
    "error": {
        "type": "ai_gateway_live_only",
        "message": (
            "AI Gateway configuration (gateways, agents, agent tokens, firewall and PII policies) "
            "is shared with Live mode, so a Test-mode credential can read it but not change it. "
            "Make this change with a Live API key on api.knoxcall.com."
        ),
        "request_id": "req_live_only",
    }
}


def _test_mode_client(calls: list[str]) -> KnoxCallAsync:
    def handler(req: httpx.Request) -> httpx.Response:
        calls.append(f"{req.method} {req.url.path}")
        exempt = bool(re.search(r"/mcp-servers(/|$)", req.url.path)) or bool(
            re.search(r"/(firewall-policies|pii-recognizers)/test$", req.url.path)
        )
        if req.method == "GET" or exempt:
            return httpx.Response(200, json={
                "data": {"id": "ag_live", "slug": "prod-assistant", "firewall_policy_id": "fp_1"},
                "meta": {"request_id": "req_read"},
            })
        return httpx.Response(403, json=_LIVE_ONLY, headers={"X-Request-Id": "req_live_only"})

    return KnoxCallAsync(
        tenant="acme",
        base_url="https://sandbox.example.test",
        bootstrap=AccessToken(access_token="kc_test_x"),
        http=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
    )


_REFUSED = [
    ("create_gateway", lambda gw: gw.create_gateway(name="Prod", slug="prod")),
    ("update_gateway", lambda gw: gw.update_gateway("gw_1", name="Prod 2")),
    ("delete_gateway", lambda gw: gw.delete_gateway("gw_1")),
    ("create_agent", lambda gw: gw.create_agent("gw_1", name="Copilot", slug="copilot")),
    ("update_agent", lambda gw: gw.update_agent("ag_live", name="renamed")),
    ("delete_agent", lambda gw: gw.delete_agent("ag_live")),
    ("mint_token", lambda gw: gw.mint_token("ag_live", kind="agent")),
    ("revoke_token", lambda gw: gw.revoke_token("ag_live", "tok_1")),
    ("revoke_gateway_token", lambda gw: gw.revoke_gateway_token("gw_1", "tok_1")),
    ("delete_firewall_policy", lambda gw: gw.delete_firewall_policy("fp_1")),
    ("delete_pii_policy", lambda gw: gw.delete_pii_policy("pp_1")),
    ("delete_pii_recognizer", lambda gw: gw.delete_pii_recognizer("rc_1")),
]


@pytest.mark.asyncio
@pytest.mark.parametrize("name,call", _REFUSED, ids=[n for n, _ in _REFUSED])
async def test_test_mode_write_is_a_typed_permission_denied(name, call):
    calls: list[str] = []
    async with _test_mode_client(calls) as client:
        with pytest.raises(PermissionDeniedError) as info:
            await call(client.ai_gateway)
    err = info.value
    assert err.status == 403
    assert err.code == "ai_gateway_live_only"
    assert err.request_id == "req_live_only"
    # A 403 is not retryable: the same Test credential gets the same answer.
    assert len(calls) == 1, calls


@pytest.mark.asyncio
async def test_a_read_through_the_same_test_mode_client_still_returns_the_row():
    async with _test_mode_client([]) as client:
        agent = await client.ai_gateway.get_agent("ag_live")
    assert agent["id"] == "ag_live"
    assert agent["firewall_policy_id"] == "fp_1"


@pytest.mark.asyncio
async def test_an_mcp_server_write_is_not_refused():
    async with _test_mode_client([]) as client:
        server = await client.ai_gateway.update_mcp_server("mcp_test", name="tools")
    assert server["id"] == "ag_live"
