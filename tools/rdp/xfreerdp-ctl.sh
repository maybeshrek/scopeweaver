#!/usr/bin/env bash
# Headless interactive RDP helper: Xvfb + xfreerdp + xdotool + scrot.
#
# The container has no physical display, so xfreerdp runs inside a virtual X
# server (Xvfb). Agents can drive the session from Bash:
#
#   xfreerdp-ctl.sh start <host> <user> <password> [domain] [port] [WxH]
#   xfreerdp-ctl.sh shot  [/app/loot/rdp/shot.png]
#   xfreerdp-ctl.sh type  "whoami"
#   xfreerdp-ctl.sh key   Return
#   xfreerdp-ctl.sh click 640 360 [1|3]
#   xfreerdp-ctl.sh status
#   xfreerdp-ctl.sh stop
#
# State (display, pids, xfreerdp log) lives in ${RDP_STATE:-/app/loot/rdp}.
set -uo pipefail

STATE="${RDP_STATE:-/app/loot/rdp}"
mkdir -p "$STATE"
DISPLAY_NUM="${RDP_DISPLAY:-:99}"
export DISPLAY="$DISPLAY_NUM"

have() { command -v "$1" >/dev/null 2>&1; }

start_session() {
  local host="${1:-}" user="${2:-}" pass="${3:-}" domain="${4:-}" port="${5:-3389}" size="${6:-1280x800}"
  if [ -z "$host" ] || [ -z "$user" ] || [ -z "$pass" ]; then
    echo "usage: $0 start <host> <user> <password> [domain] [port] [WxH]" >&2
    exit 2
  fi
  for b in Xvfb xfreerdp xdotool scrot; do
    have "$b" || { echo "missing $b in image" >&2; exit 1; }
  done
  if [ -f "$STATE/xvfb.pid" ] && kill -0 "$(cat "$STATE/xvfb.pid")" 2>/dev/null; then
    echo "[=] Xvfb already running on $DISPLAY_NUM"
  else
    Xvfb "$DISPLAY_NUM" -screen 0 "${size}x24" -nolisten tcp >"$STATE/xvfb.log" 2>&1 &
    echo $! > "$STATE/xvfb.pid"
    sleep 1
  fi
  if [ -f "$STATE/xfreerdp.pid" ] && kill -0 "$(cat "$STATE/xfreerdp.pid")" 2>/dev/null; then
    echo "[=] xfreerdp already running (pid $(cat "$STATE/xfreerdp.pid")); stop first"
    return 0
  fi
  local -a args=(/v:"$host" /u:"$user" /p:"$pass" /cert:ignore /w:"${size%x*}" /h:"${size#*x}")
  [ -n "$domain" ] && args+=(/d:"$domain")
  [ "$port" != "3389" ] && args+=(/port:"$port")
  xfreerdp "${args[@]}" >"$STATE/xfreerdp.log" 2>&1 &
  echo $! > "$STATE/xfreerdp.pid"
  echo "$DISPLAY_NUM" > "$STATE/display"
  sleep 2
  # bring the RDP window to focus for keyboard/mouse injection
  xdotool search --sync --onlyvisible --class xfreerdp windowactivate --sync 2>/dev/null \
    || xdotool search --sync --onlyvisible --name "FreeRDP" windowactivate --sync 2>/dev/null || true
  if kill -0 "$(cat "$STATE/xfreerdp.pid")" 2>/dev/null; then
    echo "[+] xfreerdp started pid $(cat "$STATE/xfreerdp.pid") on DISPLAY=$DISPLAY_NUM"
    echo "    log: $STATE/xfreerdp.log"
  else
    echo "[!] xfreerdp exited immediately; log:"; tail -n 20 "$STATE/xfreerdp.log" 2>/dev/null
    return 1
  fi
}

shot() {
  local out="${1:-$STATE/shot.png}"
  have scrot || { echo "missing scrot" >&2; exit 1; }
  scrot -o "$out" && echo "[+] screenshot: $out"
}

stop_session() {
  for p in xfreerdp xvfb; do
    if [ -f "$STATE/$p.pid" ]; then
      kill "$(cat "$STATE/$p.pid")" 2>/dev/null || true
      rm -f "$STATE/$p.pid"
    fi
  done
  echo "[+] stopped"
}

status() {
  for p in xvfb xfreerdp; do
    if [ -f "$STATE/$p.pid" ] && kill -0 "$(cat "$STATE/$p.pid")" 2>/dev/null; then
      echo "$p: running (pid $(cat "$STATE/$p.pid"))"
    else
      echo "$p: stopped"
    fi
  done
  [ -f "$STATE/xfreerdp.log" ] && { echo "--- log tail ---"; tail -n 8 "$STATE/xfreerdp.log"; }
}

cmd="${1:-}"; shift || true
[ -f "$STATE/display" ] && export DISPLAY="$(cat "$STATE/display")"
case "$cmd" in
  start) start_session "$@" ;;
  shot) shot "$@" ;;
  type) have xdotool || { echo "missing xdotool" >&2; exit 1; }; xdotool type --delay 20 -- "$*" ;;
  key) have xdotool || { echo "missing xdotool" >&2; exit 1; }; xdotool key -- "$@" ;;
  click) have xdotool || { echo "missing xdotool" >&2; exit 1; }; xdotool mousemove "$1" "$2" click "${3:-1}" ;;
  status) status ;;
  stop) stop_session ;;
  *) sed -n '2,22p' "$0"; exit 0 ;;
esac
