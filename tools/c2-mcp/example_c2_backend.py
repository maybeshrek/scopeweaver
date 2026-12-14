#!/usr/bin/env python3
"""Reference mock of the generic C2 HTTP contract (tools/c2-mcp/README.md).

Usage:
    python3 example_c2_backend.py --port 9000 --token secret

It exposes one fake agent and echoes commands, so you can verify the MCP
bridge end-to-end before pointing it at your real C2:

    C2_BACKEND=http C2_API_URL=http://127.0.0.1:9000 C2_API_TOKEN=secret \
        python3 tools/c2-mcp/server.py
"""

from __future__ import annotations

import argparse
import base64
import json
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

AGENT = {"id": "agent-1", "kind": "implant", "hostname": "demo-host", "username": "demo",
         "os": "linux", "arch": "amd64", "status": "active"}
LISTENERS: dict[str, dict] = {}
FILES: dict[str, bytes] = {}


class Handler(BaseHTTPRequestHandler):
    token = ""

    def log_message(self, fmt, *args):  # keep stderr quiet
        pass

    def _send(self, code: int, obj: dict):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _auth(self) -> bool:
        if not self.token:
            return True
        return self.headers.get("Authorization", "") == f"Bearer {self.token}"

    def _body(self) -> dict:
        n = int(self.headers.get("Content-Length", "0") or "0")
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode())
        except Exception:
            return {}

    def do_GET(self):
        if not self._auth():
            return self._send(401, {"error": "unauthorized"})
        if self.path == "/health":
            return self._send(200, {"ok": True})
        if self.path == "/agents":
            return self._send(200, {"agents": [AGENT]})
        if self.path == "/listeners":
            return self._send(200, {"listeners": list(LISTENERS.values())})
        if self.path.startswith("/agents/") and "/download" in self.path:
            agent_part, _, rest = self.path.partition("/download")
            if agent_part != f"/agents/{AGENT['id']}":
                return self._send(404, {"error": "agent not found"})
            path = FILES.get("last_path", "")
            data = FILES.get(path, b"")
            return self._send(200, {"name": path.rsplit("/", 1)[-1] or "file.bin",
                                    "content_base64": base64.b64encode(data).decode()})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if not self._auth():
            return self._send(401, {"error": "unauthorized"})
        body = self._body()
        if self.path == "/listeners":
            lid = f"job-{len(LISTENERS) + 1}"
            LISTENERS[lid] = {"id": lid, "protocol": body.get("protocol", "http"),
                              "lhost": body.get("lhost", "0.0.0.0"),
                              "lport": body.get("lport", 0)}
            return self._send(200, {"listener": LISTENERS[lid]})
        if self.path.startswith("/listeners/") and self.path.endswith("/stop"):
            lid = self.path.split("/")[2]
            LISTENERS.pop(lid, None)
            return self._send(200, {"stopped": True, "listener_id": lid})
        parts = self.path.strip("/").split("/")
        if len(parts) == 3 and parts[0] == "agents":
            aid, action = parts[1], parts[2]
            if aid != AGENT["id"]:
                return self._send(404, {"error": "agent not found"})
            if action == "exec":
                cmd = body.get("command", "")
                return self._send(200, {"exit_code": 0, "output": f"[demo:{aid}] {cmd}"})
            if action == "upload":
                remote = body.get("remote_path", "/tmp/upload.bin")
                data = base64.b64decode(body.get("content_base64", ""))
                FILES[remote] = data
                FILES["last_path"] = remote
                return self._send(200, {"ok": True, "path": remote, "bytes": len(data)})
            if action == "download":
                remote = body.get("remote_path", "")
                if remote not in FILES:
                    return self._send(404, {"error": "file not found"})
                return self._send(200, {"name": remote.rsplit("/", 1)[-1],
                                        "content_base64": base64.b64encode(FILES[remote]).decode()})
            if action == "kill":
                return self._send(200, {"killed": True, "agent_id": aid})
        return self._send(404, {"error": "not found"})

    def do_DELETE(self):
        if not self._auth():
            return self._send(401, {"error": "unauthorized"})
        if self.path.startswith("/listeners/"):
            lid = self.path.rsplit("/", 1)[-1]
            LISTENERS.pop(lid, None)
            return self._send(200, {"stopped": True, "listener_id": lid})
        return self._send(404, {"error": "not found"})


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--port", type=int, default=9000)
    p.add_argument("--token", default="")
    args = p.parse_args()
    Handler.token = args.token
    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(f"mock C2 backend on http://127.0.0.1:{args.port} (agent-{uuid.uuid4().hex[:4]} demo)")
    srv.serve_forever()


if __name__ == "__main__":
    main()
