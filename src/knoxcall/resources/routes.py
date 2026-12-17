"""Routes resource — mirrors routes.ts."""

from __future__ import annotations
from typing import Any, AsyncIterator, TYPE_CHECKING
from urllib.parse import quote

from .._envelope import unwrap
from ..types import (
    Route,
    RouteAction,
    RouteDetail,
    RouteEnvironmentConfig,
    RouteEnvironmentListItem,
    RouteFull,
    RouteLogPage,
    RoutePage,
)

if TYPE_CHECKING:
    from ..core import APIClient


class RoutesResource:
    def __init__(self, client: "APIClient") -> None:
        self._client = client

    async def list(self, *, page: int | None = None, per_page: int | None = None) -> RoutePage:
        """List routes (paginated — server default 20/page, cap 100)."""
        query: dict[str, Any] = {}
        if page is not None:
            query["page"] = page
        if per_page is not None:
            query["per_page"] = per_page
        return await self._client.request(method="GET", path="/v1/routes", query=query or None)

    async def iterate(
        self, *, page: int = 1, per_page: int | None = None
    ) -> AsyncIterator[Route]:
        """Yield every route, walking pages until ``meta.total_pages``."""
        current = page
        while True:
            result = await self.list(page=current, per_page=per_page)
            data = result.get("data") or []
            for r in data:
                yield r
            meta = result.get("meta") or {}
            if not data or current >= int(meta.get("total_pages") or 0):
                return
            current += 1

    async def get(self, route_id: str) -> RouteDetail:
        return unwrap(await self._client.request(
            method="GET", path=f"/v1/routes/{quote(route_id, safe='')}"
        ))

    async def create(
        self,
        *,
        name: str,
        target_base_url: str,
        idempotency_key: str | None = None,
    ) -> RouteFull:
        return unwrap(await self._client.request(
            method="POST",
            path="/v1/routes",
            body={"name": name, "target_base_url": target_base_url},
            idempotency_key=idempotency_key,
        ))

    async def update(
        self,
        route_id: str,
        *,
        name: str | None = None,
        target_base_url: str | None = None,
        enabled: bool | None = None,
        requires_clients: bool | None = None,
        intercept_enabled: bool | None = None,
        idempotency_key: str | None = None,
    ) -> RouteFull:
        """Update a route.

        A route that carries a standing `decrypt` or `detokenize` field action is
        destination-locked: storing a destination URL it does not already store
        (`target_base_url`, or a `method_configs[].target_url`), or switching on
        one it stores but does not send to (a disabled environment, an idle
        method target), or sending it through an `egress_server_id` /
        `data_plane_node_id` it does not already send through, answers 403 unless
        the credential holds the action's own permission (`transit:decrypt` /
        `vault:detokenize`). A token issued to a person is always refused
        (`forbidden`); a narrowed OAuth token without the scope gets
        `insufficient_scope`. Nothing is written; do not retry it unchanged.
        A `PATCH` that sets `data_plane_node_id` (not a parameter of this method
        today) can also answer 409 `data_plane_node_changed`: that VPN connection
        was re-pointed while the request was being checked, and nothing was
        written; re-read it and retry.
        See sdk/PARITY.md ("Moving a route that decrypts or detokenizes").
        """
        body: dict[str, Any] = {}
        if name is not None:
            body["name"] = name
        if target_base_url is not None:
            body["target_base_url"] = target_base_url
        if enabled is not None:
            body["enabled"] = enabled
        if requires_clients is not None:
            body["requires_clients"] = requires_clients
        if intercept_enabled is not None:
            body["intercept_enabled"] = intercept_enabled
        return unwrap(await self._client.request(
            method="PATCH",
            path=f"/v1/routes/{quote(route_id, safe='')}",
            body=body,
            idempotency_key=idempotency_key,
        ))

    async def delete(self, route_id: str, *, idempotency_key: str | None = None) -> None:
        await self._client.request(
            method="DELETE",
            path=f"/v1/routes/{quote(route_id, safe='')}",
            idempotency_key=idempotency_key,
        )

    async def get_logs(
        self, route_id: str, *, page: int | None = None, per_page: int | None = None
    ) -> RouteLogPage:
        query: dict[str, Any] = {}
        if page is not None:
            query["page"] = page
        if per_page is not None:
            query["per_page"] = per_page
        return await self._client.request(
            method="GET",
            path=f"/v1/routes/{quote(route_id, safe='')}/logs",
            query=query or None,
        )

    async def list_environments(self, route_id: str) -> list[RouteEnvironmentListItem]:
        return unwrap(await self._client.request(
            method="GET", path=f"/v1/routes/{quote(route_id, safe='')}/environments"
        ))

    async def upsert_environment(
        self,
        route_id: str,
        env_name: str,
        *,
        target_base_url: str | None = None,
        inject_headers: dict[str, Any] | None = None,
        inject_body: dict[str, Any] | None = None,
        # DEPRECATED: never applied to any request, and this endpoint never even
        # read it -- the handler did not destructure the field, so it was silently
        # dropped on every call. It is now refused with 400 (wave-2 row 2-273);
        # an empty list is still accepted as a no-op. Use {{secret_id:<uuid>}} /
        # {{secret:<name>}} placeholders in the request body your client sends.
        # Retained so the API's own explanatory refusal reaches the caller.
        injection_rules: list[Any] | None = None,
        ip_allowlist: list[str] | None = None,
        require_signature: bool | None = None,
        signature_tolerance_sec: int | None = None,
        rate_limit_enabled: bool | None = None,
        rate_limit_requests: int | None = None,
        rate_limit_window_sec: int | None = None,
        rate_limit_burst: int | None = None,
        allowed_methods: list[str] | None = None,
        intercept_enabled: bool | None = None,
        idempotency_key: str | None = None,
    ) -> RouteEnvironmentConfig:
        """Create or update an environment override.

        A route that carries a standing `decrypt` or `detokenize` field action is
        destination-locked: storing a destination URL it does not already store
        (`target_base_url`, or a `method_configs[].target_url`), or switching on
        one it stores but does not send to (a disabled environment, an idle
        method target), answers 403 unless
        the credential holds the action's own permission (`transit:decrypt` /
        `vault:detokenize`). A token issued to a person is always refused
        (`forbidden`); a narrowed OAuth token without the scope gets
        `insufficient_scope`. Nothing is written; do not retry it unchanged.
        See sdk/PARITY.md ("Moving a route that decrypts or detokenizes").

        A credential-shaped literal in `inject_headers` / `inject_body`
        (`Bearer sk_live_...`, a vendor token, PEM private key material), or any
        literal under a header whose name always carries a credential
        (`Authorization`, `Cookie`, `X-Api-Key`, any `*-Api-Key`, ...), answers
        400 `inline_credential`: a `KnoxCallError` whose `code` is
        `"inline_credential"`, and nothing is written. Reference a secret
        instead (`Bearer {{secret:NAME}}`). A value stored before that check is
        refused too when it is written back unchanged. See sdk/PARITY.md §11.

        A destination read back as "" is WITHHELD (it carries a credential that
        cannot be removed without changing where requests go). Sending the read
        back must not clear it: `target_base_url` None, "" or blank, or a
        `method_configs` entry for a withheld method with `target_url` empty or
        absent, answers 400 `validation_error` and nothing is written
        (sdk/PARITY.md, row 3-853 fold 2).

        A destination (`target_base_url`, a `method_configs` `target_url`) may
        reference a Secret in a query parameter value, `?key={{secret:NAME}}` or
        `{{secret_id:<uuid>}}`: the route proxy substitutes it when it sends the
        request and logs only the reference, and that parameter is always sent
        after the caller's own query. Credential material in a destination's path
        or query, or a reference anywhere else, answers 400 `inline_credential`.
        See sdk/PARITY.md ("A route's destination references a Secret").

        A pack's placeholder upstream (`your-store.com`, `your-org.okta.com`, ...: a
        host a pack ships for you to replace, which belongs to whoever claims it) is
        never served. Enabling an environment whose stored target is still one, or
        writing one into an environment that is enabled, answers 400
        `validation_error` naming the missing Target URL, and nothing is written. Set
        your own `target_base_url` with `enabled: true` in the same call. See
        sdk/PARITY.md ("Pack placeholder upstreams").

        `signature_tolerance_sec`, `rate_limit_requests`, `rate_limit_window_sec`
        and `rate_limit_burst` are 32-bit: at most 2147483647. A value the server
        cannot store as one answers 400 `validation_error` and nothing is written;
        do not retry it unchanged. See sdk/PARITY.md ("The four integer caller
        controls are 32-bit").
        """
        body: dict[str, Any] = {}
        if intercept_enabled is not None:
            body["intercept_enabled"] = intercept_enabled
        if target_base_url is not None:
            body["target_base_url"] = target_base_url
        if inject_headers is not None:
            body["inject_headers_json"] = inject_headers
        if inject_body is not None:
            body["inject_body_json"] = inject_body
        if injection_rules is not None:
            body["injection_rules"] = injection_rules
        if ip_allowlist is not None:
            body["ip_allowlist"] = ip_allowlist
        if require_signature is not None:
            body["require_signature"] = require_signature
        if signature_tolerance_sec is not None:
            body["signature_tolerance_sec"] = signature_tolerance_sec
        if rate_limit_enabled is not None:
            body["rate_limit_enabled"] = rate_limit_enabled
        if rate_limit_requests is not None:
            body["rate_limit_requests"] = rate_limit_requests
        if rate_limit_window_sec is not None:
            body["rate_limit_window_sec"] = rate_limit_window_sec
        if rate_limit_burst is not None:
            body["rate_limit_burst"] = rate_limit_burst
        if allowed_methods is not None:
            body["allowed_methods"] = allowed_methods
        return unwrap(await self._client.request(
            method="PUT",
            path=f"/v1/routes/{quote(route_id, safe='')}/environments/{quote(env_name, safe='')}",
            body=body,
            idempotency_key=idempotency_key,
        ))

    async def delete_environment(
        self, route_id: str, env_name: str, *, idempotency_key: str | None = None
    ) -> None:
        await self._client.request(
            method="DELETE",
            path=f"/v1/routes/{quote(route_id, safe='')}/environments/{quote(env_name, safe='')}",
            idempotency_key=idempotency_key,
        )

    # ── Relay field-actions (declarative field-level encrypt/decrypt/tokenize) ──

    async def list_actions(self, route_id: str) -> list[RouteAction]:
        return unwrap(await self._client.request(
            method="GET", path=f"/v1/routes/{quote(route_id, safe='')}/actions"
        ))

    async def create_action(
        self,
        route_id: str,
        *,
        direction: str,
        action: str,
        selectors: list[str],
        key_name: str | None = None,
        data_role: str | None = None,
        content_type: str | None = None,
        sort_order: int | None = None,
        idempotency_key: str | None = None,
    ) -> RouteAction:
        """Create a field-action.

        ``direction``: ``"request"`` | ``"response"``;
        ``action``: ``"encrypt"`` | ``"decrypt"`` | ``"tokenize"`` | ``"detokenize"``.
        """
        body: dict[str, Any] = {"direction": direction, "action": action, "selectors": selectors}
        if key_name is not None:
            body["key_name"] = key_name
        if data_role is not None:
            body["data_role"] = data_role
        if content_type is not None:
            body["content_type"] = content_type
        if sort_order is not None:
            body["sort_order"] = sort_order
        return unwrap(await self._client.request(
            method="POST",
            path=f"/v1/routes/{quote(route_id, safe='')}/actions",
            body=body,
            idempotency_key=idempotency_key,
        ))

    async def delete_action(
        self, route_id: str, action_id: str, *, idempotency_key: str | None = None
    ) -> None:
        await self._client.request(
            method="DELETE",
            path=f"/v1/routes/{quote(route_id, safe='')}/actions/{quote(action_id, safe='')}",
            idempotency_key=idempotency_key,
        )
