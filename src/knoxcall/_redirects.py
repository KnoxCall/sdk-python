"""The SDK never follows a redirect (PARITY §4 and §5; wave-3 row 3-1020).

WHY. httpx does not follow redirects by default, but a caller may hand the
client an ``httpx.AsyncClient(follow_redirects=True)``, and the Node and Go
SDKs did follow: on a cross-origin hop those libraries drop ``Authorization``
and copy every other header, so a data-plane ``call()`` whose upstream answered
``302 Location: https://elsewhere/`` re-sent the legacy ``x-knoxcall-key`` and
an ``ephemeral()`` re-sent ``X-Knox-Upstream-Authorization`` (a 307/308 re-sent
the body too). The data plane relays an upstream's 3xx with its ``Location``,
and a tenant chooses the upstream. httpx strips ``Authorization`` on a
cross-origin redirect and keeps custom headers, so a following client leaks
the same two headers here.

THE RULE, identical in all five SDKs:

* every request this SDK sends to KnoxCall passes ``follow_redirects=False``
  per request, which overrides a caller-supplied client's default, so nothing
  is ever sent to a ``Location`` (same-origin included);
* ``call()`` / ``ephemeral()`` return the 3xx raw (the upstream's status
  belongs to the caller, PARITY §5);
* every other request that carries a credential (management, the token
  endpoint, the credentials-file refresh, ``exchange_token``, the CLI) raises
  ``redirect_refused`` naming the target ORIGIN. The full ``Location`` is never
  echoed: it can carry a presigned signature.

Guard: ``tests/test_redirects.py`` drives the real client over two real local
origins from ``sdk/fixtures/redirect-policy.json``.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin, urlsplit

from .errors import KnoxCallError

#: The machine code on every refused redirect, in all five SDKs.
REDIRECT_REFUSED = "redirect_refused"


def is_redirect_status(status: int) -> bool:
    """A redirect: any 3xx except 304 Not Modified, which is not a redirect."""
    return 300 <= status < 400 and status != 304


_DEFAULT_PORTS = {"http": 80, "https": 443}


def _origin(url: str) -> str:
    """``scheme://host[:port]`` and nothing else.

    Built from the hostname and port, never from ``netloc``: ``netloc`` keeps
    any userinfo, so ``https://user:SECRET@evil.example/`` would have put the
    password in the error message. The other four SDKs name the host only.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    if ":" in host:  # an IPv6 literal: urlsplit drops its brackets
        host = f"[{host}]"
    try:
        port = parts.port
    except ValueError:  # a port that is not a number
        port = None
    suffix = f":{port}" if port is not None and port != _DEFAULT_PORTS.get(parts.scheme) else ""
    return f"{parts.scheme}://{host}{suffix}"


def redirect_target_origin(request_url: str, location: str | None) -> str:
    """``scheme://host[:port]`` of where a ``Location`` points, resolved against the request URL."""
    if not location:
        return "(no Location header)"
    try:
        return _origin(urljoin(request_url, location))
    except ValueError:
        return "(an unparseable Location)"


def redirect_refused_message(status: int, request_url: str, location: str | None) -> str:
    """The one message, so all five SDKs say the same thing."""
    return (
        f"refused to follow a {status} redirect from {_origin(request_url)} to "
        f"{redirect_target_origin(request_url, location)}: KnoxCall SDKs never follow redirects, "
        "so no credential is re-sent (PARITY §4). Check the base URL."
    )


def redirect_refused_error(
    status: int,
    request_url: str,
    headers: dict[str, str],
    body: Any = None,
) -> KnoxCallError:
    """The error a credential-bearing, non-data-plane request raises on a 3xx."""
    return KnoxCallError(
        redirect_refused_message(status, request_url, headers.get("location")),
        status=status,
        code=REDIRECT_REFUSED,
        request_id=headers.get("x-request-id"),
        headers=headers,
        body=body,
    )
