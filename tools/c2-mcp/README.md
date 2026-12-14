# Generic C2 MCP bridge

`tools/c2-mcp/server.py` is a **backend-agnostic** stdio MCP server. It exposes a
fixed C2 tool surface to ScopeWeaver agents (`mcp__C2__<tool>`) and routes calls
to a pluggable backend, so you can connect **your own C2 agent** — not only
Sliver.

```
ScopeWeaver agents ──MCP stdio──► tools/c2-mcp/server.py ──┬─ http   ─► your C2 REST API
                                                           └─ sliver ─► Sliver gRPC (sliver-py)
```

If your C2 agent already speaks MCP itself (stdio, Streamable HTTP or legacy
SSE), you don't need this bridge at all — add it directly on the MCP page. The
bridge is for C2 agents that expose a CLI/REST/private protocol instead.

## Core tool surface (every backend)

| Tool | Purpose |
|---|---|
| `backend_info` | Active backend name + capabilities |
| `list_agents` | Agents/implants/sessions/beacons (`id`, `kind`, host/user/OS...) |
| `run_command` | Shell command on an agent → `{exit_code, output}` |
| `upload_file` | Upload from `/app/loot` to an agent |
| `download_file` | Download remote file into `/app/loot/downloads` |
| `kill_agent` | Terminate an agent/session |
| `list_listeners` / `start_listener` / `stop_listener` | C2 listeners (if backend supports) |

The Sliver backend additionally exposes `list_processes`, `list_dir`,
`screenshot`, `list_implants`, `generate_implant`.

## Configuration

| Env / flag | Meaning |
|---|---|
| `C2_BACKEND` / `--backend` | `http` or `sliver` (auto-detected from `C2_API_URL` / Sliver cfg if unset) |
| `C2_API_URL` | Base URL of your C2 REST API (http backend) |
| `C2_API_TOKEN` | Optional `Authorization: Bearer <token>` for the http backend |
| `C2_API_HEADERS` | Optional JSON object of extra HTTP headers |
| `SLIVER_OPERATOR_CONFIG` / `--config` | Sliver operator cfg (sliver backend) |
| `C2_LOOT` / `--loot` | Loot dir for uploads/downloads/screenshots (default `/app/loot`) |
| `C2_TIMEOUT` / `--timeout` | Default command timeout, seconds (90) |

## 1. HTTP backend contract (for your own C2)

Implement these JSON endpoints on your C2 agent/server; anything in the
response can include extra fields. All paths relative to `C2_API_URL`;
`Authorization: Bearer <C2_API_TOKEN>` is sent when `C2_API_TOKEN` is set.

| Method & path | Request body | Response |
|---|---|---|
| `GET /agents` | — | `{"agents":[{"id":"a1","kind":"implant","hostname":"...","username":"...","os":"linux","arch":"amd64","status":"active"}]}` (bare list accepted) |
| `POST /agents/{id}/exec` | `{"command":"whoami","timeout":90}` | `{"exit_code":0,"output":"..."}` (`status`/`stdout`/`stderr`/`error` also accepted) |
| `POST /agents/{id}/upload` | `{"remote_path":"/tmp/x","content_base64":"..."}` | `{"ok":true,"path":"/tmp/x","bytes":123}` |
| `POST /agents/{id}/download` | `{"remote_path":"/tmp/x"}` | `{"content_base64":"...","name":"x"}` |
| `GET /agents/{id}/download?remote_path=...` | — | JSON as above **or** raw bytes (`application/octet-stream`) |
| `POST /agents/{id}/kill` | `{"force":false}` | `{"killed":true}` |
| `GET /listeners` | — | `{"listeners":[{"id":"1","protocol":"http","lport":8080}]}` |
| `POST /listeners` | `{"protocol":"http","lhost":"0.0.0.0","lport":8080,...}` | `{"listener":{...}}` |
| `DELETE /listeners/{id}` (fallback `POST /listeners/{id}/stop`) | — | `{"stopped":true}` |
| `GET /health` | — | 200 (optional) |

`id` may be returned as `id`, `agent_id`, `ID` or `name`; it is stringified.
Missing listener endpoints simply make the listener tools return a clear error
— the rest keeps working.

Test the adapter without your C2 using the bundled mock:

```bash
python3 tools/c2-mcp/example_c2_backend.py --port 9000 --token secret &
C2_BACKEND=http C2_API_URL=http://127.0.0.1:9000 C2_API_TOKEN=secret \
  python3 tools/c2-mcp/server.py
```

## 2. Sliver backend

Use `C2_BACKEND=sliver` with a multiplayer operator config mounted at
`/app/loot/sliver/operator.cfg` (create on the Sliver server:
`sliver-server operator --name scope --lhost <ip-reachable-from-container> --permissions all`).
The cfg holds mTLS keys + token — keep it in `./loot` (git-ignored).

Caveat: `sliver-py` 0.0.19 is the last upstream release (Sliver 1.5 protobufs).
Core RPCs are stable; `generate_implant` is best-effort on Sliver ≥1.7 — if the
server rejects it, generate the implant with `sliver-client` and use the MCP
tools to operate the resulting agents.

## 3. Enabling in ScopeWeaver

The fork seeds a **disabled** MCP row named **C2** (`db/pentest_tools.go`,
`seedPentestC2MCP`):

- transport `stdio`, command `python3`, args `["/app/tools/c2-mcp/server.py"]`
- env: `{"C2_BACKEND":"http","C2_API_URL":"","C2_API_TOKEN":"","SLIVER_OPERATOR_CONFIG":"/app/loot/sliver/operator.cfg"}`

On the MCP page: set `C2_BACKEND` (and URL/token or Sliver cfg), enable the row,
discover tools, bind them to `pentest`/`worker` agents.

Unattended runs: every MCP tool is `permission.AskUser` (denied after timeout by
default). The fork seeds an **OFF-by-default** intercept rule
`[Pentest] auto-allow C2 MCP calls` with pattern `^mcp__C2__`. Enable it only
for unattended engagements. If you rename the MCP row, adjust the regex.
