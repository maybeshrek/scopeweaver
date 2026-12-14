#!/usr/bin/env python3
"""Generic C2 MCP bridge for ScopeWeaver (stdio, newline-delimited JSON-RPC).

One MCP server, pluggable C2 backends:

    C2_BACKEND=http     Generic REST/JSON adapter. Any C2 agent that implements
                        the small contract in tools/c2-mcp/README.md works
                        (C2_API_URL + optional C2_API_TOKEN).
    C2_BACKEND=sliver   Sliver adapter over its gRPC multiplayer API using
                        sliver-py and an operator cfg (SLIVER_OPERATOR_CONFIG).

If your C2 agent already speaks MCP (stdio / Streamable HTTP / legacy SSE),
you do not need this bridge at all: add it directly on the MCP page.

Environment:
    C2_BACKEND              http | sliver (auto-detected from URL / cfg if unset)
    C2_API_URL              http backend base URL, e.g. http://host.docker.internal:9000
    C2_API_TOKEN            optional bearer token for the http backend
    C2_API_HEADERS          optional JSON object of extra HTTP headers
    SLIVER_OPERATOR_CONFIG  Sliver operator cfg path (sliver backend)
    C2_LOOT / SLIVER_LOOT   loot dir for uploads/downloads/screenshots (default /app/loot)
    C2_TIMEOUT              default command timeout in seconds (default 90)

Generic tools (all backends): backend_info, list_agents, run_command,
upload_file, download_file, kill_agent, list_listeners, start_listener,
stop_listener. Backends may expose extra tools (Sliver adds list_processes,
list_dir, screenshot, list_implants, generate_implant).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import glob
import json
import os
import sys
import threading
import time
from typing import Any

from backends import C2Backend, C2Error, HTTPBackend, SliverBackend

VERSION = "0.2.0"


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Generic C2 MCP bridge (stdio)")
    p.add_argument("--backend", default=os.environ.get("C2_BACKEND", ""),
                   help="http | sliver (auto-detected if omitted)")
    p.add_argument("--config", default=os.environ.get("SLIVER_OPERATOR_CONFIG", ""),
                   help="Sliver operator cfg (sliver backend only)")
    p.add_argument("--loot", default=os.environ.get("C2_LOOT", os.environ.get("SLIVER_LOOT", "/app/loot")),
                   help="Loot directory (uploads/downloads/screenshots)")
    p.add_argument("--timeout", type=int, default=int(os.environ.get("C2_TIMEOUT", "90")),
                   help="Default command timeout in seconds")
    p.add_argument("--version", action="store_true")
    return p.parse_args()


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _clip(text: str, limit: int = 60000) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n...[truncated, {len(text) - limit} more chars]"


def _json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=2, default=str)


def _ensure_loot_path(loot_dir: str, rel: str) -> str:
    root = os.path.realpath(loot_dir)
    target = os.path.realpath(os.path.join(root, rel))
    if target != root and not target.startswith(root + os.sep):
        raise C2Error(f"local_path must stay inside {root}")
    return target


def _has_sliver_cfg(loot_dir: str, cfg_path: str) -> bool:
    if cfg_path and os.path.isfile(os.path.expanduser(cfg_path)):
        return True
    if os.path.isfile(os.path.join(loot_dir, "sliver", "operator.cfg")):
        return True
    return bool(glob.glob(os.path.expanduser("~/.sliver-client/configs/*.cfg")))


def build_backend(args: argparse.Namespace) -> C2Backend:
    loot = os.path.abspath(args.loot)
    kind = (args.backend or "").lower()
    api_url = os.environ.get("C2_API_URL", "").strip()
    if not kind:
        if api_url:
            kind = "http"
        elif args.config or _has_sliver_cfg(loot, args.config):
            kind = "sliver"
        else:
            kind = "http"
    if kind == "http":
        extra = {}
        raw_headers = os.environ.get("C2_API_HEADERS", "").strip()
        if raw_headers:
            try:
                extra = json.loads(raw_headers)
            except Exception as exc:
                raise C2Error(f"C2_API_HEADERS is not valid JSON: {exc}") from exc
        return HTTPBackend(api_url, token=os.environ.get("C2_API_TOKEN", ""),
                           extra_headers=extra, timeout=args.timeout)
    if kind == "sliver":
        return SliverBackend(args.config, loot, args.timeout)
    raise C2Error(f"unknown C2_BACKEND '{kind}' (expected http or sliver)")


# ---------------------------------------------------------------------------
# Core generic tools
# ---------------------------------------------------------------------------

async def tool_backend_info(backend: C2Backend, args: dict, loot_dir: str) -> str:
    caps = await backend.capabilities()
    info = {"backend": backend.name, "capabilities": caps}
    if isinstance(backend, HTTPBackend):
        info["api_url"] = backend.base_url
    return _json(info)


async def tool_list_agents(backend: C2Backend, args: dict, loot_dir: str) -> str:
    agents = await backend.list_agents()
    return _json({"count": len(agents), "agents": agents})


async def tool_run_command(backend: C2Backend, args: dict, loot_dir: str) -> str:
    agent_id = str(args.get("agent_id", ""))
    command = args.get("command", "")
    if not agent_id or not command:
        raise C2Error("agent_id and command are required")
    timeout = int(args.get("timeout", getattr(backend, "timeout", 90)))
    result = await backend.run_command(agent_id, command, timeout)
    if isinstance(result, dict) and "output" in result:
        result = dict(result)
        result["output"] = _clip(_text(result["output"]))
    return _json(result)


async def tool_upload_file(backend: C2Backend, args: dict, loot_dir: str) -> str:
    agent_id = str(args.get("agent_id", ""))
    local_path = args.get("local_path", "")
    remote_path = args.get("remote_path", "")
    if not agent_id or not local_path or not remote_path:
        raise C2Error("agent_id, local_path and remote_path are required")
    timeout = int(args.get("timeout", getattr(backend, "timeout", 90)))
    source = _ensure_loot_path(loot_dir, local_path)
    if not os.path.isfile(source):
        raise C2Error(f"local file not found inside loot: {source}")
    with open(source, "rb") as fh:
        data = fh.read()
    result = await backend.upload_file(agent_id, remote_path, data, timeout)
    if isinstance(result, dict):
        result.setdefault("bytes", len(data))
    return _json(result)


async def tool_download_file(backend: C2Backend, args: dict, loot_dir: str) -> str:
    agent_id = str(args.get("agent_id", ""))
    remote_path = args.get("remote_path", "")
    if not agent_id or not remote_path:
        raise C2Error("agent_id and remote_path are required")
    timeout = int(args.get("timeout", getattr(backend, "timeout", 90)))
    name, data = await backend.download_file(agent_id, remote_path, timeout)
    safe_name = os.path.basename(name.replace("\\", "/")) or "download.bin"
    out_dir = os.path.join(loot_dir, "downloads")
    os.makedirs(out_dir, exist_ok=True)
    dest = os.path.join(out_dir, f"{int(time.time())}_{safe_name}")
    with open(dest, "wb") as fh:
        fh.write(data)
    result: dict = {"saved_to": dest, "bytes": len(data), "name": safe_name}
    if len(data) <= 32768:
        try:
            result["text"] = data.decode("utf-8")
        except UnicodeDecodeError:
            result["base64"] = base64.b64encode(data).decode()
    return _json(result)


async def tool_kill_agent(backend: C2Backend, args: dict, loot_dir: str) -> str:
    agent_id = str(args.get("agent_id", ""))
    if not agent_id:
        raise C2Error("agent_id is required")
    return _json(await backend.kill_agent(agent_id, bool(args.get("force", False))))


async def tool_list_listeners(backend: C2Backend, args: dict, loot_dir: str) -> str:
    listeners = await backend.list_listeners()
    return _json({"count": len(listeners), "listeners": listeners})


async def tool_start_listener(backend: C2Backend, args: dict, loot_dir: str) -> str:
    params = dict(args) if args else {}
    return _json(await backend.start_listener(params))


async def tool_stop_listener(backend: C2Backend, args: dict, loot_dir: str) -> str:
    listener_id = args.get("listener_id", args.get("id", ""))
    if listener_id == "" or listener_id is None:
        raise C2Error("listener_id is required")
    return _json(await backend.stop_listener(listener_id))


AGENT_ID = {"agent_id": {"type": "string", "description": "Agent/implant id from list_agents"}}
TIMEOUT = {"timeout": {"type": "integer", "description": "Seconds (default 90)"}}

CORE_TOOLS: list[dict] = [
    {
        "name": "backend_info",
        "description": "Show the active C2 backend (http or sliver) and its capabilities.",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": tool_backend_info,
    },
    {
        "name": "list_agents",
        "description": "List connected C2 agents/implants/sessions/beacons with id, kind, host, user, OS and status.",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": tool_list_agents,
    },
    {
        "name": "run_command",
        "description": "Run a shell command on a C2 agent and return exit code + stdout/stderr.",
        "inputSchema": {
            "type": "object",
            "properties": {**AGENT_ID, "command": {"type": "string", "description": "Shell command"},
                           **TIMEOUT},
            "required": ["agent_id", "command"],
        },
        "handler": tool_run_command,
    },
    {
        "name": "upload_file",
        "description": "Upload a file from the container loot dir (/app/loot, e.g. tools-win/ or payloads/) to a C2 agent. local_path must stay inside loot.",
        "inputSchema": {
            "type": "object",
            "properties": {**AGENT_ID,
                           "local_path": {"type": "string", "description": "Path relative to loot dir"},
                           "remote_path": {"type": "string", "description": "Destination path on the target"},
                           **TIMEOUT},
            "required": ["agent_id", "local_path", "remote_path"],
        },
        "handler": tool_upload_file,
    },
    {
        "name": "download_file",
        "description": "Download a remote file from a C2 agent into /app/loot/downloads; returns saved path, size and text/base64 preview for small files.",
        "inputSchema": {
            "type": "object",
            "properties": {**AGENT_ID, "remote_path": {"type": "string"}, **TIMEOUT},
            "required": ["agent_id", "remote_path"],
        },
        "handler": tool_download_file,
    },
    {
        "name": "kill_agent",
        "description": "Terminate/kill a C2 agent or session by id.",
        "inputSchema": {
            "type": "object",
            "properties": {**AGENT_ID, "force": {"type": "boolean", "default": False}},
            "required": ["agent_id"],
        },
        "handler": tool_kill_agent,
    },
    {
        "name": "list_listeners",
        "description": "List C2 listeners/jobs if the backend supports them.",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": tool_list_listeners,
    },
    {
        "name": "start_listener",
        "description": "Start a C2 listener (backend-specific parameters: protocol, lhost, lport, domain, website).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "protocol": {"type": "string", "description": "e.g. mtls, http, https, dns"},
                "lhost": {"type": "string", "description": "Listen address, e.g. 0.0.0.0"},
                "lport": {"type": "integer", "description": "Listen port"},
                "domain": {"type": "string"},
                "website": {"type": "string"},
                "persistent": {"type": "boolean", "default": False},
            },
            "required": ["protocol", "lhost", "lport"],
        },
        "handler": tool_start_listener,
    },
    {
        "name": "stop_listener",
        "description": "Stop a C2 listener/job by id.",
        "inputSchema": {
            "type": "object",
            "properties": {"listener_id": {"type": "string"}},
            "required": ["listener_id"],
        },
        "handler": tool_stop_listener,
    },
]


def all_tools(backend: C2Backend) -> list[dict]:
    return CORE_TOOLS + list(backend.extra_tools())


# ---------------------------------------------------------------------------
# Minimal MCP stdio JSON-RPC server (newline-delimited JSON, MCP 2024-11-05)
# ---------------------------------------------------------------------------

def _send(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, ensure_ascii=False) + "\n")
    sys.stdout.flush()


def _result(req_id: Any, result: Any) -> None:
    _send({"jsonrpc": "2.0", "id": req_id, "result": result})


def _error(req_id: Any, code: int, message: str) -> None:
    _send({"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}})


async def handle_request(req: dict, backend: C2Backend, loot_dir: str, tool_map: dict) -> None:
    method = req.get("method", "")
    req_id = req.get("id")
    params = req.get("params") or {}

    if method == "initialize":
        _result(req_id, {
            "protocolVersion": params.get("protocolVersion", "2024-11-05"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "c2", "version": VERSION},
        })
        return
    if method in ("notifications/initialized", "notifications/cancelled"):
        return
    if method == "ping":
        _result(req_id, {})
        return
    if method == "tools/list":
        tools = list(tool_map.values())
        _result(req_id, {"tools": [
            {"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"]}
            for t in tools
        ]})
        return
    if method == "tools/call":
        name = params.get("name", "")
        tool = tool_map.get(name)
        if not tool:
            _result(req_id, {"content": [{"type": "text", "text": f"unknown tool: {name}"}], "isError": True})
            return
        try:
            text = await tool["handler"](backend, params.get("arguments") or {}, loot_dir)
            _result(req_id, {"content": [{"type": "text", "text": text}], "isError": False})
        except C2Error as exc:
            _result(req_id, {"content": [{"type": "text", "text": f"Error: {exc}"}], "isError": True})
        except Exception as exc:
            _result(req_id, {"content": [{"type": "text", "text": f"Error: {type(exc).__name__}: {exc}"}],
                             "isError": True})
        return
    if req_id is not None:
        _error(req_id, -32601, f"Method not found: {method}")


async def run_server(backend: C2Backend, loot_dir: str) -> None:
    tool_map = {t["name"]: t for t in all_tools(backend)}
    loop = asyncio.get_running_loop()
    queue: asyncio.Queue = asyncio.Queue()

    def reader() -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            loop.call_soon_threadsafe(queue.put_nowait, line)
        loop.call_soon_threadsafe(queue.put_nowait, None)

    threading.Thread(target=reader, daemon=True).start()
    while True:
        line = await queue.get()
        if line is None:
            break
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(req, dict):
            continue
        try:
            await handle_request(req, backend, loot_dir, tool_map)
        except Exception as exc:
            if req.get("id") is not None:
                _error(req.get("id"), -32603, f"internal error: {exc}")
    await backend.close()


def main() -> None:
    args = parse_args()
    if args.version:
        print(f"c2-mcp {VERSION}")
        return
    loot_dir = os.path.abspath(args.loot)
    try:
        backend = build_backend(args)
    except C2Error as exc:
        # Keep the stdio server alive so tools/list still works and the error is
        # surfaced on the first tool call instead of a client handshake crash.
        class BrokenBackend(C2Backend):
            name = "unconfigured"

            async def capabilities(self):
                return []

            async def list_agents(self):
                raise C2Error(str(exc))

            async def run_command(self, *_a, **_k):
                raise C2Error(str(exc))

            async def upload_file(self, *_a, **_k):
                raise C2Error(str(exc))

            async def download_file(self, *_a, **_k):
                raise C2Error(str(exc))

            async def kill_agent(self, *_a, **_k):
                raise C2Error(str(exc))

        backend = BrokenBackend()
    try:
        asyncio.run(run_server(backend, loot_dir))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
