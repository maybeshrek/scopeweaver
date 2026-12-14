#!/usr/bin/env bash
# Fetch cracking wordlists OUTSIDE the image and expose them to the container.
#
# Wordlists are deliberately not baked into the image: SecLists is ~1.5 GB and
# rockyou is 133 MB, which would triple image size and go stale the moment it is
# built. Instead this script populates ./loot/wordlists, which is bind-mounted at
# /app/loot (docker-compose.override.yml), so hashcat/john/hydra can read them at
# /app/loot/wordlists/... and they survive image rebuilds.
#
# Usage:
#   bash scripts/fetch-wordlists.sh            # SecLists (git, shallow) + rockyou
#   bash scripts/fetch-wordlists.sh --minimal  # rockyou only
#   SKIP_ROCKYOU=1 bash scripts/fetch-wordlists.sh
#
# Bring your own lists instead if egress is restricted: drop files into
# ./loot/wordlists/ and skip this script entirely.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${DEST:-$ROOT/loot/wordlists}"
mkdir -p "$DEST"

echo "[*] target: $DEST"

fetch_rockyou() {
  if [ -s "$DEST/rockyou.txt" ]; then
    echo "[=] rockyou.txt already present"
    return
  fi
  # Prefer a SecLists copy if it is already there; otherwise say so instead of
  # pulling an unverified rockyou from a random mirror.
  if [ -s "$DEST/SecLists/Passwords/Leaked-Databases/rockyou.txt.tar.gz" ]; then
    tar -xzf "$DEST/SecLists/Passwords/Leaked-Databases/rockyou.txt.tar.gz" -C "$DEST"
    echo "[+] rockyou.txt extracted from SecLists"
    return
  fi
  echo "[!] rockyou.txt not found and no verified source configured."
  echo "    Put your own copy at $DEST/rockyou.txt, then re-run."
}

if [ "${1:-}" = "--minimal" ]; then
  fetch_rockyou
  exit 0
fi

if [ -d "$DEST/SecLists/.git" ]; then
  echo "[=] SecLists already cloned; pulling"
  git -C "$DEST/SecLists" pull --ff-only || true
else
  echo "[*] cloning SecLists (shallow, ~700 MB) ..."
  git clone --depth 1 https://github.com/danielmiessler/SecLists "$DEST/SecLists" \
    || echo "[!] clone failed - drop lists into $DEST manually"
fi

[ -n "${SKIP_ROCKYOU:-}" ] || fetch_rockyou

echo
echo "[+] done. Inside the container:"
echo "    ls /app/loot/wordlists/SecLists/Discovery/Web-Content/"
echo "    hashcat -m 13100 hashes.txt /app/loot/wordlists/rockyou.txt"
