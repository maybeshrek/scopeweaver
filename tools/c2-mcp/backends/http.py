"""Generic HTTP/JSON backend for the C2 MCP bridge.

Point it at any C2 server/agent that implements the small REST contract below
(see tools/c2-mcp/README.md). Everything is plain JSON over HTTP(S) with an
optional bearer token; no vendor SDK is required.

Contract (all paths relative to C2_API_URL):

    GET    /agents
        -> {"agents": [{"id": "...", "kind": "...", "hostname": "...", ...}, ...]}
           (a bare JSON list is also accepted)

    POST   /agents/{id}/exec
        body {"command": "whoami", "timeout": 90}
        -> {"exit_code": 0, "output": "..."}            (status/stdout also accepted)

    POST   /agents/{id}/upload
        body {"remote_path": "/tmp/x", "content_base64": "..."}
        -> {"ok": true, "path": "/tmp/x", "bytes": 123}

    POST   /agents/{id}/download
        body {"remote_path": "/tmp/x"}
        -> {"content_base64": "...", "name": "x"}
           (or raw bytes with Content-Type application/octet-stream)

    POST   /agents/{id}/kill
        body {"force": false}
        -> {"killed": true}

    GET    /listeners
        -> {"listeners": [{"id": "1", "protocol": "http", ...}, ...]}

    POST   /listeners
        body {"protocol": "http", "lhost": "0.0.0.0", "lport": 8080, ...}
        -> {"listener": {...}}

    DELETE /listeners/{id}   (falls back to POST /listeners/{id}/stop)
        -> {"stopped": true}

Optional: GET /health -> 200.

If your C2 agent already speaks MCP itself (stdio, Streamable HTTP or legacy
SSE), skip this adapter and add it directly as an MCP server in the ScopeWeaver
UI — the platform already supports arbitrary MCP servers.
"""

from __future__ import annotations

import asyncio
import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .base import C2Backend, C2Error


class HTTPBackend(C2Backend):
    name = "http"

    def __init__(self, base_url: str, token: str = "", extra_headers: dict | None = None,
                 timeout: int = 90):
        self.base_url = (base_url or "").rstrip("/")
        if not self.base_url:
            raise C2Error("C2_API_URL is required for the http backend")
        self.token = token or ""
        self.extra_headers = extra_headers or {}
        self.timeout = timeout

    # --- transport ----------------------------------------------------------
    def _headers(self, has_body: bool = False) -> dict:
        h = {"Accept": "application/json"}
        if has_body:
            h["Content-Type"] = "application/json"
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        h.update(self.extra_headers)
        return h

    def _request_sync(self, method: str, path: str, body: dict | None = None,
                      timeout: int | None = None) -> tuple[int, bytes, dict]:
        url = self.base_url + path
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self._headers(data is not None), method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout or self.timeout) as resp:
                return resp.status, resp.read(), dict(resp.headers)
        except urllib.error.HTTPError as exc:
            snippet = ""
            try:
                snippet = exc.read().decode("utf-8", "replace")[:500]
            except Exception:
                pass
            raise C2Error(f"C2 HTTP {method} {path} -> {exc.code}: {snippet}") from exc
        except urllib.error.URLError as exc:
            raise C2Error(f"C2 HTTP {method} {path} failed: {exc.reason}") from exc

    async def _request(self, method: str, path: str, body: dict | None = None,
                       timeout: int | None = None, expect_json: bool = True):
        status, raw, headers = await asyncio.to_thread(self._request_sync, method, path, body, timeout)
        if not expect_json:
            return raw, headers
        if not raw:
            return {}
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise C2Error(f"C2 HTTP {method} {path} returned non-JSON response") from exc

    @staticmethod
    def _q(value: str) -> str:
        return urllib.parse.quote(str(value), safe="")

    # --- core contract ------------------------------------------------------
    async def capabilities(self) -> list[str]:
        return ["agents", "run_command", "upload_file", "download_file", "kill_agent", "listeners"]

    async def list_agents(self) -> list[dict]:
        data = await self._request("GET", "/agents")
        agents = data.get("agents", []) if isinstance(data, dict) else data
        if not isinstance(agents, list):
            raise C2Error("GET /agents must return a list or {'agents': [...]}")
        out = []
        for a in agents:
            if not isinstance(a, dict):
                continue
            norm = dict(a)
            aid = norm.get("id") or norm.get("agent_id") or norm.get("ID") or norm.get("name")
            if not aid:
                continue
            norm["id"] = str(aid)
            norm.setdefault("kind", "implant")
            out.append(norm)
        return out

    async def run_command(self, agent_id: str, command: str, timeout: int) -> dict:
        data = await self._request("POST", f"/agents/{self._q(agent_id)}/exec",
                                   {"command": command, "timeout": timeout}, timeout=timeout + 10)
        if not isinstance(data, dict):
            return {"exit_code": 0, "output": str(data)}
        exit_code = data.get("exit_code", data.get("status", data.get("returncode", 0)))
        output = data.get("output", data.get("stdout", ""))
        if isinstance(output, (dict, list)):
            output = json.dumps(output, ensure_ascii=False)
        result = {"exit_code": exit_code, "output": str(output)}
        if data.get("error"):
            result["error"] = data["error"]
        if data.get("stderr"):
            result["output"] = (result["output"] + ("\n" if result["output"] else "") +
                                "[stderr]\n" + str(data["stderr"]))
        return result

    async def upload_file(self, agent_id: str, remote_path: str, data: bytes, timeout: int) -> dict:
        res = await self._request("POST", f"/agents/{self._q(agent_id)}/upload",
                                  {"remote_path": remote_path,
                                   "content_base64": base64.b64encode(data).decode()},
                                  timeout=timeout + 10)
        if isinstance(res, dict):
            out = dict(res)
            out.setdefault("ok", True)
            out.setdefault("bytes", len(data))
            out.setdefault("path", remote_path)
            return out
        return {"ok": True, "bytes": len(data), "path": remote_path}

    async def download_file(self, agent_id: str, remote_path: str, timeout: int) -> tuple[str, bytes]:
        status, raw, headers = await asyncio.to_thread(
            self._request_sync, "GET",
            f"/agents/{self._q(agent_id)}/download?remote_path={self._q(remote_path)}",
            None, timeout + 10)
        ctype = (headers.get("Content-Type") or headers.get("content-type") or "").lower()
        if "application/json" in ctype:
            try:
                data = json.loads(raw.decode("utf-8"))
            except Exception as exc:
                raise C2Error("download returned invalid JSON") from exc
            name = data.get("name") or remote_path.replace("\\", "/").rsplit("/", 1)[-1] or "download.bin"
            if data.get("content_base64"):
                return name, base64.b64decode(data["content_base64"])
            if data.get("content") is not None:
                return name, str(data["content"]).encode()
            raise C2Error("download JSON has neither content_base64 nor content")
        name = remote_path.replace("\\", "/").rsplit("/", 1)[-1] or "download.bin"
        return name, raw

    async def kill_agent(self, agent_id: str, force: bool = False) -> dict:
        res = await self._request("POST", f"/agents/{self._q(agent_id)}/kill", {"force": force})
        out = dict(res) if isinstance(res, dict) else {}
        out.setdefault("killed", True)
        out.setdefault("agent_id", agent_id)
        return out

    # --- optional listeners -------------------------------------------------
    async def list_listeners(self) -> list[dict]:
        data = await self._request("GET", "/listeners")
        items = data.get("listeners", []) if isinstance(data, dict) else data
        if not isinstance(items, list):
            raise C2Error("GET /listeners must return a list or {'listeners': [...]}")
        return items

    async def start_listener(self, params: dict) -> dict:
        data = await self._request("POST", "/listeners", params)
        if isinstance(data, dict) and "listener" in data:
            return data
        return {"listener": data}

    async def stop_listener(self, listener_id: Any) -> dict:
        try:
            data = await self._request("DELETE", f"/listeners/{self._q(listener_id)}")
        except C2Error:
            data = await self._request("POST", f"/listeners/{self._q(listener_id)}/stop", {})
        out = dict(data) if isinstance(data, dict) else {}
        out.setdefault("stopped", True)
        out.setdefault("listener_id", listener_id)
        return out
