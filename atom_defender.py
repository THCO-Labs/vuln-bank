"""Atom Defender inline HTTP protection connector for Flask (WSGI).

Evaluates incoming requests against the Atom Defender console before Flask
route handlers execute, returns 403/429 with branded HTML or JSON on blocks,
and reports completion receipts asynchronously.
"""

from __future__ import annotations

import html
import logging
import os
import threading
from urllib.parse import quote

import requests
from flask import Flask, Response, g, jsonify, make_response, request

log = logging.getLogger("atom_defender")

_INSPECTED_HEADERS = {
    "host",
    "content-type",
    "content-length",
    "transfer-encoding",
    "origin",
    "referer",
    "accept",
    "accept-encoding",
    "x-original-url",
    "x-rewrite-url",
    "x-http-method-override",
    "x-method-override",
    "x-http-method",
    "x-middleware-subrequest",
    "x-forwarded-host",
    "x-host",
    "x-original-host",
    "x-admin",
    "x-is-admin",
    "x-superuser",
    "x-internal",
    "authorization",
}

_SKIP_PATHS = {"/healthz"}


def _prefers_html() -> bool:
    accept = (request.headers.get("Accept") or "").lower()
    if not accept or "text/html" not in accept:
        return False
    if (request.headers.get("X-Requested-With") or "").lower() == "xmlhttprequest":
        return False
    if (request.headers.get("Sec-Fetch-Dest") or "").lower() == "empty":
        return False
    return True


def _client_ip() -> str:
    xff = request.headers.get("X-Forwarded-For") or ""
    if xff:
        first = xff.split(",")[0].strip()
        if first:
            return first
    real_ip = (request.headers.get("X-Real-IP") or "").strip()
    if real_ip:
        return real_ip
    return request.remote_addr or "127.0.0.1"


def _extract_identity() -> tuple[str, list[str], dict[str, object]]:
    try:
        from auth import verify_token  # local module in vuln-bank

        raw_auth = request.headers.get("Authorization") or ""
        token = ""
        if raw_auth.lower().startswith("bearer "):
            token = raw_auth[7:].strip()
        elif request.cookies.get("token"):
            token = request.cookies.get("token", "").strip()
        if not token:
            return "", [], {}
        payload = verify_token(token)
        if not isinstance(payload, dict):
            return "", [], {}
        uid = str(payload.get("user_id") or payload.get("sub") or "")
        roles = ["admin"] if payload.get("is_admin") else ["user"]
        claims: dict[str, object] = {}
        if uid:
            claims["sub"] = uid
        if payload.get("username"):
            claims["username"] = str(payload["username"])
        return uid, roles, claims
    except Exception:
        return "", [], {}


def _render_block_html(decision_id: str, status: int, detail: str) -> str:
    safe_id = html.escape(decision_id or "unavailable")
    safe_detail = html.escape(detail)
    heading = "Too many requests" if status == 429 else "This request was blocked"
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>Blocked · Atom Defender</title>
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#f1f0e9;color:#17191d;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}
  .card{{width:min(520px,100%);background:#fff;border:1px solid #d5d6d6;border-radius:16px;padding:28px}}
  .brand{{display:flex;align-items:center;gap:8px;font-weight:600;font-size:15px;margin-bottom:16px}}
  h1{{font-size:24px;line-height:1.25;margin:0 0 8px}}
  p{{color:#515256;font-size:15px;line-height:1.5;margin:0 0 18px}}
  .ref{{background:#f8f8f4;border:1px solid #e6e5df;border-radius:10px;padding:12px 14px;font-size:13px}}
  .ref small{{display:block;color:#66676a;margin-bottom:2px}}
  code{{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}}
</style>
</head>
<body>
  <main class="card">
    <div class="brand">Atom Defender</div>
    <h1>{heading}</h1>
    <p>{safe_detail}</p>
    <div class="ref"><small>Reference ID</small><code>{safe_id}</code></div>
  </main>
</body>
</html>"""


def init_atom_defender(app: Flask) -> bool:
    api_base = (os.environ.get("ATOM_SECURITY_API_BASE") or "").strip().rstrip("/")
    app_id = (os.environ.get("ATOM_SECURITY_APP_ID") or "").strip()
    api_key = (os.environ.get("ATOM_SECURITY_APP_KEY") or "").strip()
    if not (api_base and app_id and api_key):
        log.info("Atom Defender disabled (ATOM_SECURITY_API_BASE/APP_ID/APP_KEY not set)")
        return False

    failure_mode = (os.environ.get("ATOM_SECURITY_FAILURE_MODE") or "open").strip().lower()
    if failure_mode not in ("open", "closed"):
        failure_mode = "open"
    try:
        timeout = float(os.environ.get("ATOM_SECURITY_TIMEOUT") or "2.5")
    except ValueError:
        timeout = 2.5

    base_url = f"{api_base}/api/v1/protection/apps/{quote(app_id, safe='')}"
    headers_auth = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    session = requests.Session()
    session.headers.update(headers_auth)

    def send_receipt(payload: dict) -> None:
        def _run() -> None:
            try:
                session.post(f"{base_url}/complete", json=payload, timeout=timeout)
            except Exception as exc:
                log.warning("Atom Defender receipt failed: %s", type(exc).__name__)

        threading.Thread(target=_run, name="atom-defender-receipt", daemon=True).start()

    @app.before_request
    def _atom_defender_before():
        if request.path in _SKIP_PATHS:
            return None

        raw_body = request.get_data(cache=True) or b""
        body_preview = raw_body[:65536].decode("utf-8", errors="replace")
        session_id, roles, claims = _extract_identity()
        forwarded_headers = {
            k.lower(): v
            for k, v in request.headers.items()
            if k.lower() in _INSPECTED_HEADERS
        }
        payload = {
            "path": request.path or "/",
            "method": request.method or "GET",
            "query": (request.query_string or b"").decode("latin1"),
            "source_ip": _client_ip(),
            "body_preview": body_preview,
            "session_id": session_id,
            "browser_challenge_token": request.headers.get("X-Atom-Challenge-Token", ""),
            "identity_roles": roles,
            "identity_claims": claims,
            "connector_features": ["response_headers"],
            "resource_authorized": True,
            "user_agent": request.headers.get("User-Agent", ""),
            "headers": forwarded_headers,
        }

        try:
            resp = session.post(f"{base_url}/evaluate", json=payload, timeout=timeout)
            if resp.status_code != 200:
                raise RuntimeError(f"HTTP {resp.status_code}")
            decision = resp.json()
            action = decision.get("action")
            decision_id = decision.get("decision_id") or ""
            if action not in ("allow", "block", "rate_limit", "invalidate_session") or not decision_id:
                raise RuntimeError("Invalid decision payload")
        except Exception as exc:
            log.warning("Atom Defender evaluation unavailable: %s", exc)
            if failure_mode == "closed":
                return jsonify({"error": "Protection service unavailable"}), 503
            return None

        if action != "allow":
            status = 429 if action == "rate_limit" else 403
            detail = "Request blocked by Atom Defender before reaching the application."
            send_receipt(
                {
                    "decision_id": decision_id,
                    "outcome": "blocked",
                    "http_status": status,
                    "target_invoked": False,
                    "session_revoked": False,
                    "capabilities": ["block_requests"],
                }
            )
            if _prefers_html():
                response = make_response(_render_block_html(decision_id, status, detail), status)
                response.headers["Content-Type"] = "text/html; charset=utf-8"
            else:
                response = make_response(
                    jsonify({"error": detail, "decision_id": decision_id, "status": status}),
                    status,
                )
            response.headers["X-Atom-Decision-Id"] = decision_id
            if status == 429:
                response.headers["Retry-After"] = "1"
            return response

        g._atom_decision_id = decision_id
        return None

    @app.after_request
    def _atom_defender_after(response: Response) -> Response:
        decision_id = getattr(g, "_atom_decision_id", None)
        if decision_id:
            send_receipt(
                {
                    "decision_id": decision_id,
                    "outcome": "allowed",
                    "http_status": int(response.status_code),
                    "target_invoked": True,
                    "session_revoked": False,
                    "capabilities": ["block_requests"],
                }
            )
        return response

    log.info("Atom Defender inline protection enabled for app %s", app_id)
    return True
