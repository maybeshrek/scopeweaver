"""Backend interface for the generic C2 MCP bridge.

A backend adapts one C2 framework/product to a small, tool-agnostic surface:

    list_agents()            -> list[dict]
    run_command()            -> {"exit_code": int, "output": str, ...}
    upload_file()            -> {"ok": bool, ...}
    download_file()          -> (filename: str, data: bytes)
    kill_agent()             -> {"killed": bool, ...}
    list_listeners()         -> list[dict]            (optional)
    start_listener(params)   -> {"listener": dict}    (optional)
    stop_listener(id)        -> {"stopped": bool, ...}(optional)

Agents are plain dicts. The only required keys are:
    id     unique string identifier used by every other call
    kind   free-form ("session", "beacon", "implant", ...)
Any other keys (hostname, username, os, arch, transport, status, ...) are
passed through to the agent as-is.
"""

from __future__ import annotations

from typing import Any


class C2Error(Exception):
    """Backend error surfaced to the agent as an MCP tool error."""


class Unsupported(C2Error):
    """The active backend does not implement this capability."""


class C2Backend:
    name = "base"

    async def capabilities(self) -> list[str]:
        return []

    async def close(self) -> None:
        return None

    # --- required -----------------------------------------------------------
    async def list_agents(self) -> list[dict]:
        raise NotImplementedError

    async def run_command(self, agent_id: str, command: str, timeout: int) -> dict:
        raise NotImplementedError

    async def upload_file(self, agent_id: str, remote_path: str, data: bytes, timeout: int) -> dict:
        raise NotImplementedError

    async def download_file(self, agent_id: str, remote_path: str, timeout: int) -> tuple[str, bytes]:
        raise NotImplementedError

    async def kill_agent(self, agent_id: str, force: bool = False) -> dict:
        raise NotImplementedError

    # --- optional -----------------------------------------------------------
    async def list_listeners(self) -> list[dict]:
        raise Unsupported(f"list_listeners is not supported by backend '{self.name}'")

    async def start_listener(self, params: dict) -> dict:
        raise Unsupported(f"start_listener is not supported by backend '{self.name}'")

    async def stop_listener(self, listener_id: Any) -> dict:
        raise Unsupported(f"stop_listener is not supported by backend '{self.name}'")

    # Extra MCP tools provided by this backend. Each entry is a dict with
    # name/description/inputSchema/handler(backend, args) where handler is an
    # async callable. Empty by default.
    def extra_tools(self) -> list[dict]:
        return []
