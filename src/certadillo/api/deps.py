from __future__ import annotations

import base64

from fastapi import Depends, HTTPException, Request

from certadillo.runtime import get_runtime
from certadillo.services import Actor, Platform


def platform():
    with get_runtime().platform() as p:
        yield p


def _credential(request: Request):
    """Split the request's credential into an API key and a JWT bearer.

    A Bearer token that is a `cdl_` key or is not JWT-shaped is treated as an
    API key; a JWT-shaped Bearer (three dot-separated segments) is an OIDC
    token. X-API-Key and EST's HTTP Basic password are always API keys."""
    from certadillo.auth import Credential

    api_key = request.headers.get("x-api-key")
    bearer = None
    auth = request.headers.get("authorization", "")
    low = auth.lower()
    if low.startswith("bearer "):
        tok = auth[7:].strip()
        if tok.count(".") == 2 and not tok.startswith("cdl_"):
            bearer = tok
        else:
            api_key = api_key or tok
    elif low.startswith("basic "):
        # EST clients use HTTP Basic; the password is the app credential.
        try:
            _, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
            api_key = api_key or (pw or None)
        except Exception:  # noqa: S110 - a malformed Basic header is simply no credential
            pass
    from certadillo.auth.sso import SESSION_COOKIE

    return Credential(api_key=api_key, bearer=bearer, session=request.cookies.get(SESSION_COOKIE))


def actor(request: Request, p: Platform = Depends(platform)) -> Actor:
    from certadillo.ratelimit import check_request

    a = p.authenticate_request(_credential(request))
    if a is None:
        raise HTTPException(401, "missing or invalid credential",
                            headers={"WWW-Authenticate": 'Bearer, Basic realm="certadillo"'})
    if a.via == "session" and request.method not in ("GET", "HEAD", "OPTIONS"):
        from certadillo.auth import sso

        # a cookie rides along on cross-site requests; the header and Origin do not
        if request.headers.get(sso.CSRF_HEADER) != "1" or not sso.same_origin(p.settings,
                                                                                 request.headers.get("origin")):
            raise HTTPException(403, "a console session needs the X-Certadillo-CSRF header and a same-origin request")
    check_request(p.settings, a.name, a.role)
    if a.role == "assistant":
        _assistant_gate(request, p, a)
    return a


# The only writes an AI assistant may make: a dry-run policy check, and proposals
# that become approval requests for a person to decide.
ASSISTANT_POST_PATHS = ("/api/v1/policy/check", "/api/v1/proposals", "/api/v1/evidence/query")


def assistant_meta(request: Request) -> dict:
    """What the assistant reports about itself, kept with everything it does."""
    h = request.headers
    return {k: (h.get(f"x-certadillo-{k.replace('_', '-')}") or "")[:120]
            for k in ("client", "model", "prompt_version")}


def _assistant_gate(request: Request, p: Platform, a: Actor) -> None:
    from certadillo.audit.log import record

    path = request.url.path
    details = {"method": request.method, **assistant_meta(request)}
    refusal = None
    if p.settings.assistant_disabled:
        refusal = "AI assistants are switched off on this server (CERTADILLO_ASSISTANT_DISABLED)"
    elif request.method not in ("GET", "HEAD") and not (request.method == "POST" and path in ASSISTANT_POST_PATHS):
        refusal = "an assistant key can read and propose (POST /api/v1/proposals), nothing else"
    # every call, reads and refused attempts included, goes into the audit trail
    # with what the agent says it is
    record(p.s, a.name, "assistant.refused" if refusal else "assistant.call", path[:255],
           {**details, **({"reason": refusal} if refusal else {})})
    p.commit()
    if refusal:
        raise HTTPException(403, refusal)
