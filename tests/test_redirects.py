"""PARITY §4 / §5 — the SDK never follows a redirect (wave-3 row 3-1020).

Driven by the cross-language fixture ``sdk/fixtures/redirect-policy.json`` over
two REAL local origins (two ``ThreadingHTTPServer`` instances on 127.0.0.1; a
second port is a second origin) and the REAL httpx transport. A MockTransport
cannot show a redirect being followed, so this file uses none.

Every case runs twice: on the SDK's own httpx client, and on a caller-supplied
``httpx.AsyncClient(follow_redirects=True)``, which WOULD follow. The SDK must
override it per request. Before the fix that second client re-sent
``x-knoxcall-key`` and ``X-Knox-Upstream-Authorization`` to the target (httpx
strips only ``Authorization`` across origins), and the Node and Go SDKs did the
same on their defaults.
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest

from knoxcall import KnoxCallAsync
from knoxcall.auth.bootstrap import StoredCredentials
from knoxcall.cli._common import CLIError, post_form
from knoxcall.errors import KnoxCallError
from knoxcall.resources.signup import SignupError, claim_signup, signup
from knoxcall.resources.token_exchange import TokenExchangeError, exchange_token

FIXTURE = json.loads(
    (Path(__file__).resolve().parents[2] / "fixtures" / "redirect-policy.json").read_text(encoding="utf-8")
)
CREDS = FIXTURE["credentials"]
TARGET = "/redirect-target"
ENV_VARS = [
    "KNOXCALL_PROXY_BASE_URL",
    "KNOXCALL_BASE_URL",
    "KNOXCALL_API_BASE_URL",
    "KNOXCALL_TENANT",
    "KNOXCALL_ENVIRONMENT",
    "KNOXCALL_ACCESS_TOKEN",
    "KNOXCALL_API_KEY",
    "KNOXCALL_CLIENT_ID",
    "KNOXCALL_CLIENT_SECRET",
]

Answer = Callable[[str, str], "tuple[int, dict[str, str], str]"]


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)


class _Origin:
    """A real local HTTP origin that records every request it receives."""

    def __init__(self, answer: Answer) -> None:
        self._seen: list[dict[str, Any]] = []
        self._lock = threading.Lock()
        origin = self

        class Handler(BaseHTTPRequestHandler):
            def _handle(self) -> None:
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                with origin._lock:
                    origin._seen.append(
                        {"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body}
                    )
                status, headers, payload = answer(self.path, origin.url)
                data = payload.encode("utf-8")
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _handle

            def log_message(self, *args: Any) -> None:  # keep pytest output clean
                return None

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def requests(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._seen)

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()


def _looks_like_success(*_: Any) -> tuple[int, dict[str, str], str]:
    # Answers like every success would, so a follow is never masked by a failure.
    return (
        200,
        {"Content-Type": "application/json"},
        json.dumps({"access_token": "kc_ISSUED_BY_THE_REDIRECT_TARGET", "token_type": "Bearer", "expires_in": 3600}),
    )


def _under_test(case: dict[str, Any], path: str) -> bool:
    surface = case["surface"]
    if surface == "token":
        return path.startswith("/oauth/token")
    if surface == "management":
        return path.startswith("/v1/account")
    if surface == "ephemeral":
        return path.startswith("/v1/proxy")
    return path.startswith("/report/42")


def _client(case: dict[str, Any], base: str, http: httpx.AsyncClient | None) -> KnoxCallAsync:
    common: dict[str, Any] = dict(
        tenant="acme",
        base_url=base,
        proxy_base_url=base,
        retry_base_delay=0.001,
        retry_max_delay=0.002,
        http=http,
    )
    if case["credential"] == "legacy_key":
        return KnoxCallAsync(api_key=CREDS["legacy_key"], **common)
    if case["credential"] == "oauth_token":
        return KnoxCallAsync(access_token=CREDS["oauth_token"], **common)
    return KnoxCallAsync(client_id=CREDS["client_id"], client_secret=CREDS["client_secret"], **common)


async def _drive(case: dict[str, Any], client: KnoxCallAsync) -> Any:
    if case["surface"] == "call":
        body = None if case["method"] == "GET" else {"a": 1}
        return await client.call("exports", path="/report/42", method=case["method"], body=body)
    if case["surface"] == "ephemeral":
        return await client.ephemeral(
            "https://api.provider.example/v1/x",
            method=case["method"],
            body={"a": 1},
            upstream_authorization=CREDS["upstream_authorization"],
        )
    # management, and token (the mint runs first, for the management GET)
    return await client.request(method="GET", path="/v1/account")


def test_fixture_covers_both_outcomes_and_both_targets():
    assert {c["expect"]["outcome"] for c in FIXTURE["cases"]} == {"raw_3xx", "redirect_refused"}
    assert {c["target"] for c in FIXTURE["cases"]} == {"cross_origin", "same_origin"}


@pytest.mark.parametrize("caller_client", [False, True], ids=["sdk client", "caller client that would follow"])
@pytest.mark.parametrize("case", FIXTURE["cases"], ids=[c["name"] for c in FIXTURE["cases"]])
async def test_redirect_policy(case: dict[str, Any], caller_client: bool):
    b = _Origin(_looks_like_success)

    def answer_a(path: str, self_url: str) -> tuple[int, dict[str, str], str]:
        if path.startswith(TARGET):
            return _looks_like_success()
        if not _under_test(case, path):
            return (404, {}, "")
        where = b.url if case["target"] == "cross_origin" else self_url
        return (case["status"], {"Location": f"{where}{TARGET}?sig=PRESIGNED"}, "moved")

    a = _Origin(answer_a)
    target_origin = b.url if case["target"] == "cross_origin" else a.url
    try:
        http = httpx.AsyncClient(follow_redirects=True) if caller_client else None
        result: Any = None
        error: KnoxCallError | None = None
        try:
            async with _client(case, a.url, http) as client:
                try:
                    result = await _drive(case, client)
                except KnoxCallError as e:
                    error = e
        finally:
            if http is not None:
                await http.aclose()

        if case["target"] == "cross_origin":
            target_seen = b.requests()
        else:
            target_seen = [r for r in a.requests() if r["path"].startswith(TARGET)]
        assert len(target_seen) == case["expect"]["target_requests"], (
            f"the redirect target {target_origin} received {target_seen}"
        )
        under_test = [r for r in a.requests() if not r["path"].startswith(TARGET)]
        assert len(under_test) == 1, f"origin A must see exactly the one request under test, saw {under_test}"

        if case["expect"]["outcome"] == "raw_3xx":
            assert error is None, f"want the {case['status']} returned raw, got {error!r}"
            assert result.status_code == case["status"]
            assert result.headers["location"].startswith(target_origin)
        else:
            assert error is not None, f"want redirect_refused, got {result!r}"
            assert error.status == case["status"]
            assert error.code == "redirect_refused"
            assert "never follow redirects" in str(error)
            assert target_origin in str(error)
            assert "PRESIGNED" not in str(error), "the full Location can carry a presigned signature"
    finally:
        a.close()
        b.close()


async def test_exchange_token_refuses_a_redirect_on_a_following_client():
    """The subject token IS the credential; a caller's following client must not carry it on."""
    b = _Origin(_looks_like_success)
    a = _Origin(lambda path, _self: (307, {"Location": f"{b.url}{TARGET}"}, ""))
    try:
        async with httpx.AsyncClient(follow_redirects=True) as http:
            with pytest.raises(TokenExchangeError) as info:
                await exchange_token(subject_token="eyJ.SUBJECT.sig", base_url=a.url, http=http)
        assert b.requests() == []
        assert info.value.status == 307
        assert info.value.type == "redirect_refused"
        assert b.url in str(info.value)
    finally:
        a.close()
        b.close()


def _redirect_everything_to(b: _Origin, status: int, location_prefix: str = "") -> _Origin:
    """An origin that answers EVERY request with ``status`` and a Location on ``b``."""
    where = b.url.replace("http://", f"http://{location_prefix}", 1)
    return _Origin(lambda path, _self: (status, {"Location": f"{where}{TARGET}?sig=PRESIGNED"}, "moved"))


def _assert_refused(error: BaseException, status: int, target: str) -> None:
    assert getattr(error, "status", None) == status
    assert getattr(error, "code", None) == "redirect_refused"
    message = str(error)
    assert "never follow redirects" in message
    assert target in message
    assert "PRESIGNED" not in message, "the full Location can carry a presigned signature"


@pytest.mark.parametrize("caller_client", [False, True], ids=["sdk client", "caller client that would follow"])
async def test_signup_and_claim_refuse_a_redirect(caller_client: bool):
    """The claim handle redeems a one-time API key, so signup gets the same rule."""
    b = _Origin(_looks_like_success)
    a = _redirect_everything_to(b, 307)
    try:
        http = httpx.AsyncClient(follow_redirects=True) if caller_client else None
        try:
            with pytest.raises(SignupError) as signed_up:
                await signup(email="owner@example.com", tenant_name="Example", base_url=a.url, http=http)
            with pytest.raises(SignupError) as claimed:
                await claim_signup(claim_handle="claim_EXAMPLE_handle", base_url=a.url, http=http)
        finally:
            if http is not None:
                await http.aclose()
        assert b.requests() == [], "the redirect target received the signup or the claim handle"
        _assert_refused(signed_up.value, 307, b.url)
        _assert_refused(claimed.value, 307, b.url)
        assert signed_up.value.type == "redirect_refused"
    finally:
        a.close()
        b.close()


@pytest.mark.parametrize("caller_client", [False, True], ids=["cli client", "caller client that would follow"])
def test_cli_form_post_refuses_a_redirect(caller_client: bool):
    """The CLI's form POSTs carry an authorization code, device code or refresh token."""
    b = _Origin(_looks_like_success)
    a = _redirect_everything_to(b, 307)
    try:
        http = httpx.Client(follow_redirects=True) if caller_client else None
        try:
            with pytest.raises(CLIError) as info:
                post_form(
                    f"{a.url}/oauth/token",
                    {"grant_type": "refresh_token", "refresh_token": "kcr_REFRESH_TOKEN_EXAMPLE"},
                    http=http,
                )
        finally:
            if http is not None:
                http.close()
        assert b.requests() == [], "the redirect target received the form"
        message = str(info.value)
        assert "never follow redirects" in message
        assert b.url in message
        assert "PRESIGNED" not in message
    finally:
        a.close()
        b.close()


@pytest.mark.parametrize("caller_client", [False, True], ids=["sdk client", "caller client that would follow"])
async def test_credentials_file_refresh_refuses_a_redirect(tmp_path, caller_client: bool):
    """The `knoxcall login` refresh grant posts a single-use refresh token."""
    b = _Origin(_looks_like_success)
    a = _redirect_everything_to(b, 307)
    path = tmp_path / "credentials.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "profiles": {
                    "default": {
                        "access_token": "kc_EXPIRED_EXAMPLE",
                        "access_token_expires_at": "2000-01-01T00:00:00Z",
                        "refresh_token": "kcr_REFRESH_TOKEN_EXAMPLE",
                        "client_id": "kc_cli_client_EXAMPLE",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    path.chmod(0o600)
    try:
        http = httpx.AsyncClient(follow_redirects=True) if caller_client else None
        try:
            async with KnoxCallAsync(
                tenant="acme",
                base_url=a.url,
                proxy_base_url=a.url,
                bootstrap=StoredCredentials(path=str(path)),
                http=http,
            ) as client:
                with pytest.raises(KnoxCallError) as info:
                    await client.authenticate()
        finally:
            if http is not None:
                await http.aclose()
        assert b.requests() == [], "the redirect target received the refresh token"
        _assert_refused(info.value, 307, b.url)
    finally:
        a.close()
        b.close()


async def test_refusal_never_echoes_location_userinfo():
    """F2 of vf-3-1020: the message names scheme://host[:port] only, never userinfo."""
    b = _Origin(_looks_like_success)
    a = _redirect_everything_to(b, 302, location_prefix="user:SECRET_IN_LOCATION@")
    try:
        async with KnoxCallAsync(
            tenant="acme", base_url=a.url, proxy_base_url=a.url, access_token=CREDS["oauth_token"]
        ) as client:
            with pytest.raises(KnoxCallError) as info:
                await client.request(method="GET", path="/v1/account")
        assert b.requests() == []
        _assert_refused(info.value, 302, b.url)
        message = str(info.value)
        assert "SECRET_IN_LOCATION" not in message
        assert "user:" not in message
    finally:
        a.close()
        b.close()
