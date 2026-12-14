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
| **Image** (`Dockerfile`, `ARG PENTEST_TOOLCHAIN=1`) | AD/ADCS/Kerberos (`nxc`, `impacket-*`, `certipy`, `kerbrute`, `bloodhound-ce-python`, `bloodyAD`, `ldeep`, `evil-winrm`, `coercer`, `mitm6`, `responder`), services (`snmpwalk`, `onesixtyone`, `ipmitool`, `iscsiadm`, `rsync`, `smbmap`, `redis-server`, `kcat`, `swaks`, `ssh-audit`), databases (`tsql`, `mysql`, `psql`, `redis-cli`, `odat`), cracking (`hashcat`, `john`, `medusa`), credentials (`lsassy`, `pypykatz`, `donpapi`, `gpp-decrypt`, `adidnsdump`), pivoting (`chisel`, `ligolo-proxy/agent`, `sshuttle`, `socat`, `proxychains4`), web (`sqlmap`, `ffuf`, `gobuster`, `nuclei`, `wpscan`, `droopescan`); plus PKINITtools (`gettgtpkinit`, `getnthash`, `gets4uticket`), `dnstool` (krbrelayx), `keepass4brute` + `keepassxc-cli`, `ysoserial` + `jdwp-shellifier` + JRE, `nopac`, `scapy`, `kubectl`, `smtp-user-enum`, PEASS (`linpeas`, `winPEASx64.exe`, `linux-exploit-suggester`), headless RDP (`xfreerdp` + `Xvfb` + `xdotool` + `scrot`, helper `tools/rdp/xfreerdp-ctl.sh`) |
| **Skills** (`./skills`, 38 added / 41 total) | AD/ADCS/Kerberos/relay/service/database methodology, plus three written for this fork: `hash-cracking`, `storage-share-enum`, `container-api-attack`. Descriptions are trimmed by `scripts/sync-skills.py` so the loader's 8 000-char listing budget holds |
| **Typed tools** (`db/pentest_tools.go`, 22) | `ad_*`, `adcs_*`, `smb_*`, `ldap_query`, `mssql_query`, `redis_probe`, `ssh_audit`, `vnc_capture`, `nuclei_scan`, `snmp_*`, `ipmi_probe`, `nfs_enum`, `rsync_list` — custom tools with `permission.Allowed()` (no human prompt, unlike MCP tools, which always `AskUser`) |
| **Windows tooling** (`scripts/fetch-tools-win.sh` → `./loot/tools-win`) | Curated Windows PE/PowerShell set outside the image (git-ignored): SharpCollection (`Rubeus`, `SharpHound`, `Certify`, `Seatbelt`, `SharpUp`, `SharpGPOAbuse`, `SafetyKatz`, `KrbRelayUp`, `Inveigh`, `RunasCs`, …), Mimikatz, PrintSpoofer/GodPotato, PowerView/PowerUp/Invoke-Mimikatz. Delivered through the C2 MCP `upload_file`; AV/EDR guidance + `bloodhound-ce-python` rationale in [`docs/WINDOWS-TOOLS.md`](docs/WINDOWS-TOOLS.md) |
| **Seeds** (`db/db.go`, insert-if-absent) | skill visibility for 39 built-in skills (`pentest`/`worker`, some also `auto`), off-by-default intercept rules for `^mcp__ScopeSentry__` and `^mcp__C2__`, and a disabled generic **C2** MCP row. User edits are never overwritten |
| **Generic C2 MCP bridge** (`tools/c2-mcp/`) | Backend-agnostic stdio MCP server: `http` backend (small REST contract for **your own C2 agent**) or `sliver` backend (gRPC via `sliver-py`). Core tools `list_agents`, `run_command`, `upload_file`, `download_file`, `kill_agent`, listeners; Sliver adds `list_processes/dir`, `screenshot`, `list_implants`, `generate_implant`. Seeded as disabled MCP row **C2** + off-by-default intercept rule `^mcp__C2__`. Any C2 that already speaks MCP can be added directly on the MCP page |
| **Compose** | `docker-compose.override.yml` (AD resolver via `AD_DNS`, `NET_RAW/NET_ADMIN/SYS_TIME`, `./loot` bind mount), `docker-compose.hostnet.yml` (host-networking overlay for Responder/mitm6/relay) |
| **Verification** | `scripts/verify-toolkit.sh` — binaries present, every wrapper flag still in the installed CLI's `--help`, import-level smoke test, raw sockets, loot mount |
| **Docs & helpers** | [`docs/INTERNAL-PENTEST.md`](docs/INTERNAL-PENTEST.md) — setup, tool inventory, coverage matrix (scenario → tool → skill → status), known gaps, how to re-audit; [`docs/WINDOWS-TOOLS.md`](docs/WINDOWS-TOOLS.md) — Windows tooling + AV/EDR notes; `scripts/fetch-wordlists.sh` (`make wordlists`), `scripts/fetch-tools-win.sh` (`make tools-win`) |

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
