"""``diff_replay`` tool: replay captured requests as other identities via Caido.

Results are mirrored to ``{state_dir}/authz_matrix.json`` (one entry per
request, latest run wins) and every candidate becomes a ``needs_follow_up``
coverage row, so an unconfirmed lead cannot silently drop out of the report.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import zlib
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast
from urllib.parse import urlsplit

from agents import RunContextWrapper, function_tool

from strix.core.action_approvals import check_action
from strix.core.http_diff import HttpResponse
from strix.core.retest import as_list, as_mapping
from strix.tools.coverage.tools import caller_identity, record_coverage_entry
from strix.tools.diff_replay.engine import (
    CANDIDATE_VERDICTS,
    CapturedRequest,
    SentResponse,
    run_diff_replay,
)
from strix.tools.proxy import caido_api
from strix.tools.proxy import tools as proxy_tools


if TYPE_CHECKING:
    from pathlib import Path

    from caido_sdk_client import Client


logger = logging.getLogger(__name__)

AUTHZ_MATRIX_FILENAME = "authz_matrix.json"
_MAX_BODY_BYTES = 512 * 1024
_REPLAY_TIMEOUT_SECONDS = 60
_TOOL_TIMEOUT_SECONDS = 600

_lock = threading.RLock()
_matrix: dict[str, dict[str, Any]] = {}
_path: Path | None = None

_RISK_AREAS = {
    "other_identity_gets_owner_data": "authorization: another identity gets the owner's data",
    "same_data_without_login": "authentication: same data without login",
}
_GUIDANCE = {
    "other_identity_gets_owner_data": (
        "Likely IDOR/BOLA: another identity received the owner's data. Confirm it is "
        "really the owner's private data (not shared or public by design), then report it."
    ),
    "same_data_without_login": (
        "The response is the same without any credentials. Public by design (catalogue, "
        "marketing page) -> close the coverage row as not_applicable. Personal or tenant "
        "data -> missing authentication, report it."
    ),
    "public": "The captured request carries no credentials, so there is nothing to swap.",
    "enforced": "Every other identity was denied.",
    "scoped_to_caller": (
        "Other identities got a successful but different response: usually their own data. "
        "Check whether an id in the request was simply ignored."
    ),
    "inconclusive": "No clear signal: look at the per-identity results.",
}


def hydrate_authz_matrix(state_dir: Path | None) -> None:
    """Reset the matrix and reload what a resumed run already recorded."""
    global _path  # noqa: PLW0603
    with _lock:
        _matrix.clear()
        _path = state_dir / AUTHZ_MATRIX_FILENAME if state_dir is not None else None
        if _path is None or not _path.exists():
            return
        try:
            data: Any = json.loads(_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            aside = _path.with_name(_path.name + ".corrupt")
            try:
                _path.replace(aside)
            except OSError:
                aside = _path
            logger.exception("authz matrix at %s is unreadable; kept as %s", _path, aside)
            return
        for raw in as_list(data):
            entry = as_mapping(raw)
            if entry is not None and isinstance(entry.get("request_id"), str):
                _matrix[entry["request_id"]] = dict(entry)


def get_authz_matrix() -> list[dict[str, Any]]:
    with _lock:
        return [dict(entry) for entry in _matrix.values()]


def _store(targets: list[dict[str, Any]]) -> None:
    tested_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    with _lock:
        for target in targets:
            if target.get("verdict") != "skipped":
                _matrix[str(target["request_id"])] = {**target, "tested_at": tested_at}
        if _path is None:
            return
        try:
            _path.parent.mkdir(parents=True, exist_ok=True)
            tmp = _path.with_name(f".{_path.name}.tmp")
            tmp.write_text(json.dumps(list(_matrix.values()), default=str), encoding="utf-8")
            tmp.replace(_path)
        except OSError:
            logger.exception("could not persist the authz matrix to %s", _path)


def _dechunk(body: bytes) -> bytes:
    out = bytearray()
    while body:
        size_line, _, rest = body.partition(b"\r\n")
        try:
            size = int(size_line.split(b";")[0].strip() or b"0", 16)
        except ValueError:
            return bytes(out) + body  # not chunked after all: keep what is there
        if size == 0:
            break
        out += rest[:size]
        body = rest[size + 2 :]
    return bytes(out)


def _decode_body(body: bytes, headers: dict[str, str]) -> bytes:
    """Undo chunked framing and gzip/deflate, capped at 512 KiB."""
    lowered = {k.lower(): v.lower() for k, v in headers.items()}
    if "chunked" in lowered.get("transfer-encoding", ""):
        body = _dechunk(body)
    encoding = lowered.get("content-encoding", "")
    if encoding in {"gzip", "x-gzip", "deflate"}:
        wbits = 47 if "gzip" in encoding else 15  # 47: gzip or zlib header, auto-detected
        try:
            return zlib.decompressobj(wbits).decompress(body, _MAX_BODY_BYTES)
        except zlib.error:
            return body
    return body[:_MAX_BODY_BYTES]


def _parse_response(raw: bytes | None) -> HttpResponse | None:
    """Status, headers and decoded body (up to 512 KiB, so JSON stays parseable)."""
    if not raw:
        return None
    head, _, body = raw.partition(b"\r\n\r\n")
    if not _:
        head, _, body = raw.partition(b"\n\n")
    lines = head.decode("iso-8859-1").splitlines()
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(":")
        if sep:
            headers[name.strip()] = value.strip()
    return HttpResponse(status, headers, _decode_body(body, headers).decode("utf-8", "replace"))


class CaidoTransport:
    """Fetch captured requests from and replay through the scan's Caido proxy."""

    def __init__(self, client: Client) -> None:
        self._client = client

    async def fetch(self, request_id: str) -> CapturedRequest | None:
        async def _fetch(client: Client) -> CapturedRequest | None:
            result = await caido_api.get_request_with_client(client, request_id, part="request")
            if result is None or result.request.raw is None:
                return None
            raw = result.request.raw.decode("utf-8", errors="replace")
            components = caido_api.parse_raw_request(raw)
            url = caido_api.full_url_from_components(result.request, components, {})
            return CapturedRequest(
                request_id, components["method"], url, components["headers"], components["body"]
            )

        return await proxy_tools.call_caido(self._client, _fetch)

    async def send(self, method: str, url: str, headers: dict[str, str], body: str) -> SentResponse:
        connection, raw = caido_api.build_raw_request(
            method=method, url=url, headers=headers, body=body
        )
        async with asyncio.timeout(_REPLAY_TIMEOUT_SECONDS):
            replay = await proxy_tools.call_caido(
                self._client,
                lambda client: caido_api.replay_send_raw(client, raw=raw, connection=connection),
            )
        response = _parse_response(replay.get("response_raw"))
        error = replay.get("error") or (None if response else f"status {replay.get('status')}")
        return SentResponse(response, replay.get("request_id"), error)


def _record_candidates(ctx: RunContextWrapper[Any], targets: list[dict[str, Any]]) -> list[str]:
    raw_context: object = ctx.context
    inner = cast("dict[str, Any]", raw_context) if isinstance(raw_context, dict) else {}
    if not inner.get("coverage_tools", True):
        return []
    agent_id, agent_name = caller_identity(ctx)
    entry_ids: list[str] = []
    for target in targets:
        verdict = target.get("verdict")
        if verdict not in CANDIDATE_VERDICTS:
            continue
        leaks = [
            f"{r['identity']}"
            + (f" (replay {r['replay_request_id']})" if r.get("replay_request_id") else "")
            for r in target.get("results", [])
            if r["access"] == "same_data"
        ]
        recorded = record_coverage_entry(
            surface=f"{target['method']} {urlsplit(str(target['url'])).path}",
            risk_area=_RISK_AREAS[verdict] + " (diff_replay)",
            outcome="needs_follow_up",
            evidence=(
                f"diff_replay on request {target['request_id']}: {', '.join(leaks)} received "
                "the owner's data. Confirm and report, or close with the reason."
            ),
            agent_id=agent_id,
            agent_name=agent_name,
        )
        if recorded.get("success"):
            entry_ids.append(str(recorded["entry_id"]))
    return entry_ids


@function_tool(strict_mode=False, timeout=_TOOL_TIMEOUT_SECONDS)
async def diff_replay(
    ctx: RunContextWrapper[Any],
    request_ids: list[str],
    identities: list[str],
    include_unsafe_methods: bool = False,
) -> str:
    """Replay captured requests as other identities and compare the responses.

    The fast, systematic way to test authorization (IDOR/BOLA, missing
    authentication) across many endpoints: capture each request once as its
    owner, log in as a second user, then run this instead of hand-editing
    cookies per request.

    Args:
        request_ids: Captured requests to test (from ``list_requests``), each
            made by the identity that owns the data.
        identities: Who to replay them as: ``"anonymous"`` and/or the id of
            any captured request made *by* that identity (its cookies and
            auth headers are reused, so no secret is needed). Pass a recent
            request: an identity whose own request no longer works is
            reported as unusable rather than read as "access denied".
        include_unsafe_methods: Also replay POST/PUT/PATCH/DELETE requests.
            Each such replay changes state as another user and goes through
            the action check; at most 20 per call. Off by default.

    Each request is replayed twice as its owner (baseline, and to ignore
    fields that change by themselves), then once per identity: at most 60
    requests per call. Verdicts per request:

    - ``other_identity_gets_owner_data``: likely IDOR/BOLA.
    - ``same_data_without_login``: public by design or missing authentication.
    - ``enforced`` / ``scoped_to_caller`` / ``public`` / ``inconclusive``.

    Candidates are added to the coverage ledger as ``needs_follow_up``: confirm
    and report them, or close them with the reason. Results are kept in
    ``authz_matrix.json``.
    """
    try:
        client = await proxy_tools.ctx_client(ctx)
        if client is None:
            return proxy_tools.no_client_error()

        async def approve(arguments: dict[str, Any]) -> str | None:
            # Checked as a repeat_request: it is one, sent as another identity.
            return await check_action(ctx, "repeat_request", arguments)

        result = await run_diff_replay(
            CaidoTransport(client),
            list(request_ids),
            list(identities),
            include_unsafe_methods=include_unsafe_methods,
            approve=approve,
        )
        await asyncio.to_thread(_store, result["targets"])
        result["coverage_rows"] = _record_candidates(ctx, result["targets"])
        result["guidance"] = {
            verdict: _GUIDANCE[verdict]
            for verdict in dict.fromkeys(t.get("verdict") for t in result["targets"])
            if verdict in _GUIDANCE
        }
        result["success"] = True
        return json.dumps(result, ensure_ascii=False, default=str)
    except Exception as exc:  # noqa: BLE001 - returned to the agent like every proxy tool
        return proxy_tools.tool_error("diff_replay", exc)
