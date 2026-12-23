import hmac
import os
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import ValidationError

from contracts import Input, MAX_BYTES, MODEL_TIMEOUT, Tariff
from provider import review

def secret(name: str, default_path: str) -> str:
    value = Path(os.environ.get(name, default_path)).read_text(encoding="utf-8").strip()
    if not value:
        raise RuntimeError(f"{name} is empty")
    return value


def settings() -> tuple[str, str, str, str]:
    endpoint = os.environ["MODEL_ENDPOINT"]
    url = urlsplit(endpoint)
    if url.scheme not in {"https", "http"} or not url.hostname or url.username or url.query or url.fragment:
        raise RuntimeError("MODEL_ENDPOINT must be a fixed HTTP(S) URL without credentials, query or fragment")
    model = os.environ["MODEL_NAME"].strip()
    if not model:
        raise RuntimeError("MODEL_NAME is required")
    token = secret("AGENT_TOKEN_FILE", "/run/secrets/agent.token")
    if len(token) < 24:
        raise RuntimeError("AGENT_TOKEN_FILE must contain a token of at least 24 characters")
    return endpoint, model, token, secret("MODEL_KEY_FILE", "/run/secrets/model.key")


@asynccontextmanager
async def configured(app: FastAPI):
    app.state.endpoint, app.state.model, app.state.token, key = settings()
    tariff = os.environ.get("MODEL_TARIFF", "").strip()
    app.state.tariff = Tariff.model_validate_json(tariff) if tariff else None
    async with httpx.AsyncClient(
        headers={"Authorization": f"Bearer {key}"},
        follow_redirects=False,
        trust_env=False,
        timeout=httpx.Timeout(MODEL_TIMEOUT, connect=3.0),
        transport=httpx.AsyncHTTPTransport(retries=0),
    ) as client:
        app.state.client = client
        yield


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=configured)


@app.post("/investigate")
async def investigate(request: Request) -> dict:
    auth = request.headers.get("authorization", "").encode("utf-8")
    expected = f"Bearer {request.app.state.token}".encode("utf-8")
    if not hmac.compare_digest(auth, expected):
        raise HTTPException(401, "Invalid internal token")
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BYTES:
            raise HTTPException(413, "Evidence exceeds byte limit")
        body.extend(chunk)
    try:
        package = Input.model_validate_json(body)
    except ValidationError as error:
        raise HTTPException(422, "Invalid evidence package") from error
    allowed_sources = {item.sourceId for item in package.evidence}
    ids = {item.id for item in package.facts}
    if len(allowed_sources) != len(package.evidence) or len(ids) != len(package.facts) or any(
        not allowed_sources.issuperset(item.sourceIds) for item in package.facts
    ):
        raise HTTPException(422, "Inconsistent evidence package")
    if not ids:
        return {"status": "INSUFFICIENT_EVIDENCE"}
    return await review(request.app.state.client, request.app.state.endpoint, request.app.state.model, package,
                        request.app.state.tariff)
