#!/usr/bin/env bash
# Verify that the pentest toolchain in the running container actually matches the
# arguments the typed wrappers (db/pentest_tools.go) pass to it.
#
# Two failure modes this catches:
#   1. a binary never installed (build WARN, silently skipped),
#   2. a wrapper passing a flag the installed version renamed or dropped — which
#      only surfaces mid-engagement as a wasted step.
#
# Usage:
#   docker compose exec scopeweaver /app/verify-toolkit.sh
#   docker compose cp scripts/verify-toolkit.sh scopeweaver:/app/verify-toolkit.sh
set -uo pipefail

fail=0
ok()   { printf '  ok    %s\n' "$*"; }
bad()  { printf '  FAIL  %s\n' "$*"; fail=$((fail+1)); }

# --- 1. binaries -----------------------------------------------------------
printf '\n[1] binaries\n'
for b in nxc impacket-GetUserSPNs impacket-GetNPUsers impacket-secretsdump \
         certipy bloodhound-ce-python kerbrute nuclei chisel evil-winrm \
         ldapsearch smbclient rpcclient kinit redis-cli psql mysql tsql \
         socat proxychains4 nmap masscan arp-scan tcpdump curl jq \
         responder enum4linux-ng windapsearch odat vncdotool ssh-audit \
         snmpwalk snmpget onesixtyone ipmitool iscsiadm rsync fping nbtscan \
         tftp hashcat john crunch cewl medusa ncrack patator smbmap \
         redis-server ligolo-proxy ligolo-agent wpscan \
         lsassy pypykatz donpapi ldeep dnsrecon droopescan sshuttle kcat adidnsdump gpp-decrypt \
         gettgtpkinit getnthash dnstool keepass4brute keepassxc-cli nopac \
         ysoserial java jdwp-shellifier kubectl linpeas linux-exploit-suggester \
         smtp-user-enum xfreerdp Xvfb xdotool scrot; do
  if command -v "$b" >/dev/null 2>&1; then ok "$b"; else bad "$b MISSING"; fi
done

# --- 2. wrapper flags exist in the installed CLIs --------------------------
# help() prints the CLI's help text for "<bin> [subcmd] --help".
help() { timeout 60 "$@" --help 2>&1 || timeout 60 "$@" -h 2>&1; }

check_flags() { # label, help-argv..., -- flags...
  local label=$1; shift
  local -a argv=()
  while [ "$1" != "--" ]; do argv+=("$1"); shift; done
  shift
  local out; out=$(help "${argv[@]}")
  local f
  for f in "$@"; do
    if grep -q -- "$f" <<<"$out"; then ok "$label $f"; else bad "$label $f not in help of ${argv[*]}"; fi
  done
}

printf '\n[2] nxc subcommands\n'
check_flags "nxc ldap"  nxc ldap  -- --users --groups --pass-pol
check_flags "nxc smb"   nxc smb   -- --shares --smb-sessions --loggedon-users --users --groups --continue-on-success
check_flags "nxc mssql" nxc mssql -- -q

printf '\n[3] impacket\n'
check_flags "GetUserSPNs"    impacket-GetUserSPNs    -- -request -outputfile -dc-ip
check_flags "GetNPUsers"     impacket-GetNPUsers     -- -usersfile -no-pass -format -outputfile -dc-ip
check_flags "secretsdump"    impacket-secretsdump    -- -just-dc-ntlm -outputfile -hashes

printf '\n[4] certipy\n'
check_flags "certipy find"  certipy find -- -u -p -dc-ip -vulnerable -stdout
check_flags "certipy req"   certipy req  -- -u -p -dc-ip -ca -template -upn -out
check_flags "certipy auth"  certipy auth -- -pfx -dc-ip -domain

printf '\n[5] other\n'
check_flags "ldapsearch" ldapsearch -- -H -D -w -b -s
check_flags "ssh-audit"  ssh-audit  -- -p
check_flags "nuclei"     nuclei     -- -u -severity -jsonl -o
check_flags "bloodhound-ce-python" bloodhound-ce-python -- -d -u -p -dc -ns -c --zip

# --- 3. runtime capabilities ----------------------------------------------
printf '\n[6] runtime\n'
if [ -w /app/loot ]; then ok "/app/loot writable"; else echo "  skip  /app/loot not mounted (expected outside docker compose)"; fi
if command -v nmap >/dev/null && nmap -sS -p1,22,445 127.0.0.1 >/dev/null 2>&1; then
  ok "nmap SYN scan works (NET_RAW present)"
else
  bad "nmap -sS failed - add cap_add: NET_RAW"
fi
if id -u >/dev/null 2>&1 && [ "$(id -u)" = "0" ]; then ok "running as root"; else ok "running as uid $(id -u)"; fi

# --- 4. import-level smoke test -------------------------------------------
# A cloned script can "exist" and still die on a missing python module
# (responder -> aioquic, enum4linux-ng -> yaml, windapsearch -> ldap,
# odat -> openpyxl/passlib). --help is enough to trigger every module import.
if command -v python3 >/dev/null && python3 -c 'import grpc, google.protobuf, sliver' >/dev/null 2>&1; then
  ok "C2 MCP Sliver backend deps import (grpc, protobuf, sliver)"
else
  bad "sliver-py import failed (C2 MCP sliver backend will not start)"
fi
if [ -f /app/tools/c2-mcp/server.py ]; then
  ok "generic C2 MCP bridge present (/app/tools/c2-mcp/server.py)"
else
  bad "generic C2 MCP bridge missing"
fi
if [ -x /app/tools/rdp/xfreerdp-ctl.sh ] || [ -f /app/tools/rdp/xfreerdp-ctl.sh ]; then
  ok "headless RDP helper present (/app/tools/rdp/xfreerdp-ctl.sh)"
else
  bad "RDP helper missing"
fi
if [ -s /opt/ysoserial/ysoserial.jar ]; then
  # ysoserial prints usage and exits 64 with no payload; with `set -o pipefail`
  # a direct pipeline would be marked failed, so capture the output first.
  yso_out=$(java -jar /opt/ysoserial/ysoserial.jar 2>&1 || true)
  if grep -qi 'Usage' <<<"$yso_out" && grep -qi 'ysoserial' <<<"$yso_out"; then
    ok "ysoserial jar runs on the JRE"
  else
    bad "ysoserial did not print usage (JRE/jar broken)"
  fi
else
  bad "ysoserial not runnable (missing jar or JRE)"
fi

printf '\n[7] runs without import errors\n'
for c in nxc impacket-GetUserSPNs impacket-secretsdump certipy kerbrute nuclei \
         chisel ffuf gobuster evil-winrm responder enum4linux-ng windapsearch \
         odat mitm6 coercer bloodhound-ce-python vncdotool ssh-audit whatweb \
         sqlmap smbclient ldapsearch redis-cli psql mysql tsql socat; do
  out=$(timeout 40 "$c" --help 2>&1 | head -6)
  if grep -qiE "Traceback|ModuleNotFoundError|need to install|command not found" <<<"$out"; then
    bad "$c breaks at startup: $(head -c 90 <<<"$out" | tr '\n' ' ')"
  else
    ok "$c"
  fi
done

printf '\nresult: %s\n' "$([ "$fail" -eq 0 ] && echo 'all checks passed' || echo "$fail check(s) failed")"
exit "$fail"
