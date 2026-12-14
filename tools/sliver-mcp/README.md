# Sliver C2 MCP server

`tools/sliver-mcp/server.py` is a stdio MCP server that bridges a Sliver C2
server's gRPC operator API to ScopeWeaver. It lets the pentest/worker agents
drive C2 from the normal MCP tool path (`mcp__Sliver__<tool>`):

| Tool | What it does |
|---|---|
| `list_sessions` / `list_beacons` | Active synchronous sessions and asynchronous beacons |
| `list_jobs` / `stop_listener` / `start_listener` | C2 listeners (mtls/http/https/dns) |
| `list_implants` | Previously generated builds |
| `run_command` | Shell command on a session or beacon (`cmd.exe /c` on Windows, `/bin/sh -c` otherwise) |
| `list_processes` / `list_dir` | Target enumeration |
| `upload_file` / `download_file` / `screenshot` | File transfer and screen capture; files live under `/app/loot` |
| `kill_implant` | Terminate a session or beacon |
| `generate_implant` | Best-effort Generate RPC (see compatibility note below) |
| `server_version` | Sliver server version |

## 1. Create an operator config on the Sliver server

On the host running Sliver (Kali/WSL/Linux), create a multiplayer operator
config and drop it into the bind-mounted loot directory:

```bash
sliver-server operator --name scope --lhost <IP-REACHABLE-FROM-CONTAINER> --permissions all
# copy the generated .cfg into ./loot/sliver/operator.cfg on the ScopeWeaver host
```

The container has `extra_hosts: host.docker.internal:host-gateway`, so if Sliver
runs on the Docker host use that address (or the host LAN IP) as `--lhost`.

The cfg contains mTLS keys and an operator token — keep it in `./loot/`
(git-ignored) and never commit it.

## 2. Enable the seeded MCP server

The fork seeds a disabled MCP row named **Sliver** (`db/pentest_tools.go`,
`seedPentestC2MCP`):

- transport: `stdio`
- command: `python3`
- args: `["/app/tools/sliver-mcp/server.py"]`
- env: `{"SLIVER_OPERATOR_CONFIG":"/app/loot/sliver/operator.cfg"}`

In the ScopeWeaver UI (MCP page): fill/confirm the env path, enable the server,
discover tools, and bind it to the `pentest`/`worker` agents. If the config file
is at another path, change `SLIVER_OPERATOR_CONFIG`.

## 3. Unattended runs: intercept rule

Every MCP tool call resolves to `permission.AskUser`, which blocks unattended
runs until timeout (default `deny`). The fork also seeds an **OFF-by-default**
intercept rule:

```
[Pentest] auto-allow Sliver C2 MCP calls   pattern: ^mcp__Sliver__
```

Enable it only for unattended engagements, exactly like the ScopeSentry rule.
It matches only the `mcp__Sliver__` prefix.

## 4. Compatibility and limits

- Uses [`sliver-py`](https://pypi.org/project/sliver-py/) 0.0.19 (last upstream
  release, generated from Sliver 1.5 protobufs). Core RPCs — sessions, beacons,
  execute, ls/ps, upload/download, listeners/jobs, kill — are stable and work
  against newer Sliver servers. `Generate` gained fields in Sliver 1.7, so
  `generate_implant` is best-effort; if the server rejects it, generate the
  implant with `sliver-client` on the Sliver server and use the MCP tools to
  operate the resulting sessions/beacons.
- `sliver-py` is installed with `--no-deps` next to a modern `grpcio`/`protobuf`
  because its pinned `grpcio~=1.47` predates Python 3.12 wheels.
- Beacons are asynchronous: `run_command` waits up to `timeout` seconds
  (default 90) for the beacon task result. If the beacon check-in interval is
  longer, the tool returns an error and the task stays queued on the beacon.
- Nothing in this server stores or logs the operator config contents.
