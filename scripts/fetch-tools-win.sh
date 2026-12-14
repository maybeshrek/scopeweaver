#!/usr/bin/env bash
# Fetch Windows PE / PowerShell tooling into ./loot/tools-win (git-ignored).
#
# These tools are deliberately NOT baked into the Docker image:
#   * size: dozens of .NET binaries and Mimikatz trunk would bloat the image;
#   * AV/EDR: Defender and most EDRs quarantine/flag them at rest on Windows;
#   * licensing/ethics: offensive Windows PE tooling stays operator-supplied.
#
# The loot dir is bind-mounted at /app/loot, so the agent reaches them at
#   /app/loot/tools-win/SharpCollection/<Tool>.exe
# and can drop them on a target through the C2 MCP bridge (upload_file), SMB,
# WinRM or Evil-WinRM.
#
# Usage:
#   bash scripts/fetch-tools-win.sh              # curated set (4.7 x64)
#   bash scripts/fetch-tools-win.sh --net 4.5    # .NET 4.5 x64 builds for older hosts
#   DEST=./loot/tools-win bash scripts/fetch-tools-win.sh
#
# AV note: standard releases and SharpCollection builds are well-known and get
# signatured. Keep ./loot out of Defender's real-time scan (exclusion) or keep
# the loot dir on a Linux box, re-download anything quarantined, and see
# docs/WINDOWS-TOOLS.md for compile-from-source / obfuscation options.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${DEST:-$ROOT/loot/tools-win}"
NET="4.7"
while [ $# -gt 0 ]; do
  case "$1" in
    --net) NET="${2:-4.7}"; shift 2 ;;
    --net=*) NET="${1#*=}"; shift ;;
    -h|--help) sed -n '2,25p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1"; exit 1 ;;
  esac
done
mkdir -p "$DEST/SharpCollection" "$DEST/mimikatz" "$DEST/ps1" "$DEST/potato"

echo "[*] target: $DEST  (SharpCollection .NET $NET x64)"

download() { # url dest
  local url="$1" dest="$2"
  if [ -s "$dest" ]; then
    echo "  [=] $(basename "$dest")"
    return 0
  fi
  if curl -fsSL --retry 3 --connect-timeout 15 -o "$dest.part" "$url" && mv -f "$dest.part" "$dest"; then
    echo "  [+] $(basename "$dest")"
  else
    rm -f "$dest.part"
    echo "  [!] FAILED $(basename "$dest")  ($url)"
    return 1
  fi
}

# --- SharpCollection curated set (GhostPack + community .NET tools) ---------
# Source: https://github.com/Flangvik/SharpCollection (nightly builds)
SC_BASE="https://raw.githubusercontent.com/Flangvik/SharpCollection/master/NetFramework_${NET}_x64"
SC_TOOLS=(
  Rubeus.exe Certify.exe SharpHound.exe Seatbelt.exe SharpUp.exe
  SharpGPOAbuse.exe SafetyKatz.exe BetterSafetyKatz.exe SharpKatz.exe
  SharpDPAPI.exe SharpChromium.exe SharpRDP.exe SharpWMI.exe SharpView.exe
  SharpSpray.exe SharpSCCM.exe SharpLAPS.exe SharpSuccessor.exe
  SharpZeroLogon.exe SharpBypassUAC.exe SharpWebServer.exe
  Inveigh.exe ADCSPwn.exe ForgeCert.exe PassTheCert.exe KrbRelayUp.exe
  DeployPrinterNightmare.exe InternalMonologue.exe RunasCs.exe
  GMSAPasswordReader.exe ADSearch.exe ADCollector.exe Group3r.exe Grouper2.exe
  Watson.exe Whisker.exe ShadowSpray.exe SharPersist.exe
  SharpEDRChecker.exe Snaffler.exe winPEAS.exe
)
echo "[*] SharpCollection ($NET x64)"
for t in "${SC_TOOLS[@]}"; do
  download "$SC_BASE/$t" "$DEST/SharpCollection/$t"
done

# --- Mimikatz (official trunk zip) ------------------------------------------
echo "[*] mimikatz"
if [ ! -s "$DEST/mimikatz/x64/mimikatz.exe" ]; then
  tmp="$DEST/.mimikatz_trunk.zip"
  if download "https://github.com/gentilkiwi/mimikatz/releases/download/2.2.0-20220919/mimikatz_trunk.zip" "$tmp"; then
    if command -v unzip >/dev/null 2>&1; then
      unzip -oq "$tmp" -d "$DEST/mimikatz"
    elif command -v python3 >/dev/null 2>&1; then
      python3 -m zipfile -e "$tmp" "$DEST/mimikatz"
    else
      echo "  [!] neither unzip nor python3 available to unpack mimikatz_trunk.zip"
    fi
    rm -f "$tmp"
  fi
else
  echo "  [=] mimikatz/x64/mimikatz.exe"
fi

# --- Potato / PrintSpoofer privesc (SeImpersonate) --------------------------
echo "[*] privesc helpers"
download "https://github.com/itm4n/PrintSpoofer/releases/download/v1.0/PrintSpoofer64.exe" "$DEST/potato/PrintSpoofer64.exe"
download "https://github.com/itm4n/PrintSpoofer/releases/download/v1.0/PrintSpoofer32.exe" "$DEST/potato/PrintSpoofer32.exe"
download "https://github.com/BeichenDream/GodPotato/releases/latest/download/GodPotato-NET4.exe" "$DEST/potato/GodPotato-NET4.exe"
download "https://github.com/BeichenDream/GodPotato/releases/latest/download/GodPotato-NET35.exe" "$DEST/potato/GodPotato-NET35.exe"

# --- PowerShell modules (PowerSploit) ----------------------------------------
echo "[*] PowerShell scripts"
PS_BASE="https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master"
download "$PS_BASE/Recon/PowerView.ps1" "$DEST/ps1/PowerView.ps1"
download "$PS_BASE/Privesc/PowerUp.ps1" "$DEST/ps1/PowerUp.ps1"
download "$PS_BASE/Exfiltration/Invoke-Mimikatz.ps1" "$DEST/ps1/Invoke-Mimikatz.ps1"

cat > "$DEST/README.txt" <<'EOF'
Windows tooling fetched by scripts/fetch-tools-win.sh (git-ignored, outside the image).

Inside ScopeWeaver container these are at /app/loot/tools-win/:
  SharpCollection/*.exe   .NET tooling: Rubeus, Certify, SharpHound, Seatbelt,
                          SharpUp, SharpGPOAbuse, SafetyKatz, KrbRelayUp, ...
  mimikatz/x64/*           official Mimikatz trunk (x64)
  potato/*                 PrintSpoofer64/32, GodPotato-NET4/NET35
  ps1/*                    PowerView.ps1, PowerUp.ps1, Invoke-Mimikatz.ps1

Deliver to a target via the C2 MCP upload_file tool, SMB, WinRM or Evil-WinRM.
Remember: standard builds are heavily signatured by Defender/EDR. Test in a lab,
keep this directory out of real-time AV scan, or compile/obfuscate from source.
EOF

echo
echo "[+] done. Missing files above were not fetched (network/repo change)."
echo "    In container: ls /app/loot/tools-win"
echo "    AV note: add an exclusion for '$DEST' or keep loot on a Linux host."
