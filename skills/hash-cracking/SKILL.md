---
name: "hash-cracking"
description: "Offline cracking of hashes captured during an internal engagement (Kerberoast TGS, AS-REP, NTLMv2, NTDS/NTLM, Linux shadow, SSH keys, PFX/DPAPI) with hashcat/john."
---
# Hash cracking (hashcat / john)

A hash is not a credential until it is cracked or reused. DCSync NT hashes and
NTLMv2 captures are usable directly (pass-the-hash / relay), Kerberoast TGS and
AS-REP hashes are not — they must be cracked. Treat a cracked plaintext as
CONFIRMED proof; a hash file alone is a signal.

## Mode table (hashcat `-m`)

| Source | Hashcat mode | John format | Notes |
|---|---|---|---|
| Kerberoast TGS | `13100` | `krb5tgs` (jumbo) | `impacket-GetUserSPNs -request`, strip the SPN prefix if needed |
| AS-REP | `18200` | `krb5asrep` | `impacket-GetNPUsers -format hashcat` |
| NetNTLMv2 (Responder) | `5600` | `netntlmv2` | from `/app/loot/Responder-Session.log` |
| NTLM (NTDS/SAM) | `1000` | `nt` | directly usable for PtH — crack only if you need the plaintext |
| MS-SNTP / NTLMv1 | `5500` / `5500` | `netntlm` | NTLMv1: ask for `--ntlmv1` capture |
| MS Cache 2 (DCC2) | `2100` | `mscash2` | from secretsdump `-just-dc` cache output |
| Linux shadow sha512crypt | `1800` | `sha512crypt` | `$6$` |
| Linux shadow sha256crypt | `7400` | `sha256crypt` | `$5$` |
| Bcrypt | `3200` | `bcrypt` | slow, plan budget |
| WPA/WPA2 | `22000` | `wpapsk` | hcxpcapngtool first |
| BitLocker / LUKS | `22100` / `2950` | — | recovery scenarios only |

## Workflow

```bash
cd /app/loot

# 1. look at what you have
head -3 kerberoast.txt asrep.txt 2>/dev/null
wc -l kerberoast.txt asrep.txt 2>/dev/null

# 2. wordlist first (fetch once: scripts/fetch-wordlists.sh on the host)
hashcat -m 13100 kerberoast.txt /app/loot/wordlists/rockyou.txt \
        --potfile-path /app/loot/hashcat.potfile -O -w 3 --force

# 3. rules, then masks, then the rest of the corpus
hashcat -m 13100 kerberoast.txt /app/loot/wordlists/rockyou.txt -r /usr/share/hashcat/rules/best64.rule \
        --potfile-path /app/loot/hashcat.potfile -O --force
hashcat -m 13100 kerberoast.txt -a 3 '?u?l?l?l?l?l?d?d' --potfile-path /app/loot/hashcat.potfile --force

# 4. read results (never re-run to see them)
hashcat -m 13100 kerberoast.txt --show --potfile-path /app/loot/hashcat.potfile

# 5. resume long jobs instead of restarting
hashcat -m 13100 kerberoast.txt rockyou.txt --session krb --restore
```

John alternative (slower on GPU modes, good for shadow/SSH):

```bash
unshadow /etc/passwd /etc/shadow > /app/loot/unshadowed.txt   # on the target, then copy back
john --wordlist=/app/loot/wordlists/rockyou.txt --format=sha512crypt /app/loot/unshadowed.txt
john --show --format=sha512crypt /app/loot/unshadowed.txt
```

No GPU in the container: add `--force` (hashcat then uses CPU OpenCL). Keep
`-O` (optimized kernels) on, and expect slow mode (3200/2100) to be impractical
— prefer wordlist + rules for those.

## Practical limits and rules

- One hash per line; extra fields (SPN, `krb5tgs$23$*user$realm$...`) must match
  the mode's expected format. `impacket-GetUserSPNs -format hashcat` output is
  ready for `-m 13100`.
- Always pass `--potfile-path /app/loot/hashcat.potfile` — the same file must
  survive container rebuilds and be reused between runs.
- Do not brute-force DCSync NT hashes: use them for pass-the-hash first.
- A cracked password is a finding; the cracked hash→password pair must be
  recorded with the account name, source, and time.
- If a hash is not cracked within the budget, report it as INCONCLUSIVE with
  the modes and wordlists attempted — not as "no password".
