# Windows PE tooling and AV/EDR notes

Windows binaries are **not baked into the image**. They live in
`./loot/tools-win` (git-ignored, bind-mounted at `/app/loot/tools-win`), are
downloaded on demand with `scripts/fetch-tools-win.sh`, and are delivered to
targets with the C2 MCP `upload_file` tool, SMB, WinRM or Evil-WinRM.

## What `scripts/fetch-tools-win.sh` downloads

| Location | Tools |
|---|---|
| `tools-win/SharpCollection/*.exe` | Curated nightly builds from [Flangvik/SharpCollection](https://github.com/Flangvik/SharpCollection): `Rubeus`, `Certify`, `SharpHound`, `Seatbelt`, `SharpUp`, `SharpGPOAbuse`, `SafetyKatz`, `BetterSafetyKatz`, `SharpKatz`, `SharpDPAPI`, `SharpChromium`, `SharpRDP`, `SharpWMI`, `SharpView`, `SharpSpray`, `SharpSCCM`, `SharpLAPS`, `SharpSuccessor`, `SharpZeroLogon`, `SharpBypassUAC`, `Inveigh`, `ADCSPwn`, `ForgeCert`, `PassTheCert`, `KrbRelayUp`, `DeployPrinterNightmare`, `InternalMonologue`, `RunasCs`, `GMSAPasswordReader`, `ADSearch`, `ADCollector`, `Group3r`, `Grouper2`, `Watson`, `Whisker`, `ShadowSpray`, `SharPersist`, `SharpEDRChecker`, `Snaffler`, `winPEAS` |
| `tools-win/mimikatz/x64/*` | Official Mimikatz trunk (2.2.0-20220919) |
| `tools-win/potato/*` | `PrintSpoofer64/32.exe`, `GodPotato-NET4/NET35.exe` |
| `tools-win/ps1/*` | `PowerView.ps1`, `PowerUp.ps1`, `Invoke-Mimikatz.ps1` |

```bash
bash scripts/fetch-tools-win.sh              # .NET 4.7 x64 (default)
bash scripts/fetch-tools-win.sh --net 4.5    # older hosts (Server 2012, Win8.1)
```

`GPOwned` has no maintained prebuilt Windows binary; use `SharpGPOAbuse.exe`
(above) or run the Python `GPOwned` from the Linux side against SYSVOL.

## Why `bloodhound-ce-python` is in the image

`bloodhound-ce-python` is the **collector**, not the GUI. It runs from
Linux/the container, authenticates with domain credentials, and pulls
users/groups/computers/ACLs/trusts/sessions via LDAP, SAMR, WMI and named pipes
without dropping a binary on a Windows host. Output is a ZIP of JSON files.

- Use it when you have domain credentials (or a session) and want attack-path
  data without touching a Windows host.
- `SharpHound.exe` (in `tools-win/SharpCollection`) does the same from a
  Windows host, and is the fallback when LDAP/SMB egress from the container is
  blocked.
- The BloodHound **GUI/Neo4j** runs on the operator host (or a separate
  container) and imports either ZIP. Nothing in the image needs a GUI.

If you never plan to analyse AD attack paths, the collector is harmless dead
weight; keep it because it is also pulled in as a NetExec dependency.

Note: do not confuse it with the squatted `bloodhound-python` PyPI package
(`third_party` note in `docs/INTERNAL-PENTEST.md`); only
`bloodhound-ce-python` is the real collector.

## AV/EDR: honest guidance

No public binary is "not signed anywhere": Defender/EDR signatures change daily.
Treat the default downloads as **lab-only** and adapt per engagement:

1. **Do not get them quarantined on your own host.** Add the repo's `loot`
   folder to Defender's exclusion list (admin PowerShell):

   ```powershell
   Add-MpPreference -ExclusionPath "$PWD\loot"
   ```

   or keep `./loot` on a Linux/Kali host / VM without Defender. On Windows the
   real-time scanner will quarantine `mimikatz.exe`, `Rubeus.exe`, `SharpHound.exe`
   etc. as soon as a process touches them (this is exactly what happened when a
   `find` scanned the home directory and Defender removed old `chisel`/`exp.c`).
   After any quarantine re-run `scripts/fetch-tools-win.sh`.

2. **Avoid dropping obvious binaries.** Prefer in-memory paths: Sliver
   `execute_assembly` / `execute_shellcode` / BOFs via the C2 MCP bridge, the
   Sliver Armory extensions, or PowerShell run from memory. `SafetyKatz`,
   `BetterSafetyKatz` and `SharpKatz` exist in SharpCollection specifically as
   less-signatured alternatives to raw `mimikatz.exe`.

3. **Compile from source to change signatures.** When Defender/EDR catches a
   tool, build it yourself from source (renames strings, changes hashes):

   - GhostPack repositories (`Rubeus`, `Certify`, `Seatbelt`, `SharpUp`,
     `SafetyKatz`) ship Visual Studio solutions and a `build.ps1`; recompile with
     a renamed assembly namespace.
   - `SharpHound` source: SpecterOps/BloodHound (C# collector); rebuild or use
     `bloodhound-ce-python` from Linux instead.
   - `mimikatz` source: gentilkiwi/mimikatz (`x64/mimikatz.sln`, VS build),
     or use operator-side alternatives (`pypykatz` offline dump parsing from
     Linux, `lsassy`/`donpapi` remote).
   - Use a **C2 profile / loader** (Sliver shellcode + custom loader) rather than
     a `.exe` on disk.

4. **Verify before the engagement** in a lab VM with the target's EDR/AV:
   upload → execute → check whether the endpoint alerts; have a fallback per
   technique (e.g. `bloodhound-ce-python` instead of SharpHound, `pypykatz`
   instead of Mimikatz, `lsassy`/`donpapi` instead of in-memory dump).

5. **Never commit** `loot/` — it is git-ignored and must stay out of the public
   fork.

## Headless interactive RDP

`freerdp2-x11` + `Xvfb` + `xdotool` + `scrot` are installed in the image, with
the helper `tools/rdp/xfreerdp-ctl.sh` (at `/app/tools/rdp/xfreerdp-ctl.sh`):

```bash
xfreerdp-ctl.sh start 10.0.0.5 alice 'Passw0rd!' CORP 3389 1280x800
xfreerdp-ctl.sh shot /app/loot/rdp/shot.png     # take a screenshot
xfreerdp-ctl.sh type "whoami"; xfreerdp-ctl.sh key Return
xfreerdp-ctl.sh click 640 360 1
xfreerdp-ctl.sh status
xfreerdp-ctl.sh stop
```

Everything runs inside the container's virtual display — no VNC or physical X
required. Screenshots land in `/app/loot/rdp/` so the agent can inspect them.
