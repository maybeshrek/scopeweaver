# ScopeWeaver — Internal Pentest Fork

Fork of **[cskwork/scopeweaver](https://github.com/cskwork/scopeweaver)** (upstream `a4815b6`) with an
additive **internal-network pentest layer**.

Upstream ships a web-oriented agent with three skills and a `nmap/curl/dig/whois/nc` toolset, so every
AD, ADCS, relay, service, database or pivoting step dies with `command not found`. This fork closes that
gap **without touching** the orchestration, asset graph, findings, proxy or UI code.

> **Authorization.** ScopeWeaver is a security-testing tool. Use it only against systems you own or are
> explicitly authorized to test — see [License and disclaimer](#upstream--license).

---

## Changes at a glance

Commits on top of upstream `a4815b6` (`main`):

| Commit | Summary |
|---|---|
| `e6b2569` | internal-pentest layer: toolchain, 38 skills, 22 typed tools, seeds, compose overlays, runbook |
| `b0dbd89` | fork section in the README |
| `c4f6a86` | changes-at-a-glance summary, corrected skill counts |

| Layer | Added |
|---|---|
| **Image** (`Dockerfile`, `ARG PENTEST_TOOLCHAIN=1`) | AD/ADCS/Kerberos (`nxc`, `impacket-*`, `certipy`, `kerbrute`, `bloodhound-ce-python`, `bloodyAD`, `ldeep`, `evil-winrm`, `coercer`, `mitm6`, `responder`), services (`snmpwalk`, `onesixtyone`, `ipmitool`, `iscsiadm`, `rsync`, `smbmap`, `redis-server`, `kcat`, `swaks`, `ssh-audit`), databases (`tsql`, `mysql`, `psql`, `redis-cli`, `odat`), cracking (`hashcat`, `john`, `medusa`), credentials (`lsassy`, `pypykatz`, `donpapi`, `gpp-decrypt`, `adidnsdump`), pivoting (`chisel`, `ligolo-proxy/agent`, `sshuttle`, `socat`, `proxychains4`), web (`sqlmap`, `ffuf`, `gobuster`, `nuclei`, `wpscan`, `droopescan`); plus PKINITtools (`gettgtpkinit`, `getnthash`, `gets4uticket`), `dnstool` (krbrelayx), `keepass4brute` + `keepassxc-cli`, `ysoserial` + `jdwp-shellifier` + JRE, `nopac`, `scapy`, `kubectl`, `smtp-user-enum`, PEASS (`linpeas`, `winPEASx64.exe`, `linux-exploit-suggester`) |
| **Skills** (`./skills`, 38 added / 41 total) | AD/ADCS/Kerberos/relay/service/database methodology, plus three written for this fork: `hash-cracking`, `storage-share-enum`, `container-api-attack`. Descriptions are trimmed by `scripts/sync-skills.py` so the loader's 8 000-char listing budget holds |
| **Typed tools** (`db/pentest_tools.go`, 22) | `ad_*`, `adcs_*`, `smb_*`, `ldap_query`, `mssql_query`, `redis_probe`, `ssh_audit`, `vnc_capture`, `nuclei_scan`, `snmp_*`, `ipmi_probe`, `nfs_enum`, `rsync_list` — custom tools with `permission.Allowed()` (no human prompt, unlike MCP tools, which always `AskUser`) |
| **Seeds** (`db/db.go`, insert-if-absent) | skill visibility for 39 built-in skills (`pentest`/`worker`, some also `auto`), plus an off-by-default intercept rule allowing `^mcp__ScopeSentry__` calls. User edits are never overwritten |
| **C2 MCP bridge** (`tools/sliver-mcp/`) | Stdio MCP server over Sliver's gRPC operator API (`sliver-py`): `list_sessions/beacons/jobs/implants`, `run_command`, `list_processes/dir`, `upload_file`, `download_file`, `screenshot`, `start_listener`/`stop_listener`, `kill_implant`, `generate_implant`, `server_version`. Seeded as disabled MCP row **Sliver** + off-by-default intercept rule `^mcp__Sliver__`; Sliver server stays external, operator cfg mounted from `./loot/sliver/operator.cfg` |
| **Compose** | `docker-compose.override.yml` (AD resolver via `AD_DNS`, `NET_RAW/NET_ADMIN/SYS_TIME`, `./loot` bind mount), `docker-compose.hostnet.yml` (host-networking overlay for Responder/mitm6/relay) |
| **Verification** | `scripts/verify-toolkit.sh` — binaries present, every wrapper flag still in the installed CLI's `--help`, import-level smoke test, raw sockets, loot mount |
| **Docs & helpers** | [`docs/INTERNAL-PENTEST.md`](docs/INTERNAL-PENTEST.md) — setup, tool inventory, coverage matrix (scenario → tool → skill → status), known gaps, how to re-audit; `scripts/fetch-wordlists.sh` (`make wordlists`) |

---

## Quick start

```bash
cp .env.example .env      # POSTGRES_PASSWORD, LLM key, AD_DNS=<DC_IP>
make skills               # copy + trim skill library into ./skills
mkdir -p loot data
docker compose up -d --build
docker compose exec scopeweaver bash /app/verify-toolkit.sh
```

For Responder / mitm6 / relay runs add the host-network overlay:

```bash
docker compose -f docker-compose.yml -f docker-compose.hostnet.yml up -d --build
```

---

## Coverage boundaries

Coverage boundaries are documented, not hidden: Metasploit, C2 implants, Windows PE tooling
(mimikatz/Rubeus/SharpHound, mounted from `./loot/tools-win`) and wordlists
(`make wordlists` → `./loot/wordlists`) are deliberately out of the image; the coverage matrix in
[`docs/INTERNAL-PENTEST.md`](docs/INTERNAL-PENTEST.md) lists every scenario with its status
(`full` / `bash` / `partial` / `gap`).

---

## Upstream & license

Upstream project: **https://github.com/cskwork/scopeweaver** — its full README, installation,
configuration, LLM-provider and UI documentation live there
([upstream README](https://github.com/cskwork/scopeweaver/blob/main/README.md)). Language
translations in this repository (`README.ko.md`, `README.ja.md`, `README.zh-Hans.md`, …) are upstream
documentation and do not cover the fork-specific layer; see
[`docs/INTERNAL-PENTEST.md`](docs/INTERNAL-PENTEST.md) for that.

License stays **AGPL-3.0** — see [LICENSE](LICENSE).
