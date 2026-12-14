#!/usr/bin/env python3
"""Sync an external skill library into ScopeWeaver's ./skills volume.

Why this exists
---------------
ScopeWeaver loads skills with the agentskills.io loader, which has two hard
limits (third_party/norma/skill/skill.go):

  maxSkillListingChars = 8000  -> total budget for the "- name: description"
                                  block that is re-sent every turn. Once it is
                                  exhausted, every remaining skill degrades to
                                  name-only, which tanks invocation quality.
  maxSkillDescChars    = 500   -> per-description clip.

A pentest library has long, trigger-rich descriptions (often 600-1500 chars),
so copying it verbatim makes the whole registry name-only. This script copies
the skill directories unchanged but rewrites ONLY the frontmatter description
to a compact first-sentence form, and prints the resulting listing budget.

The skill bodies (SKILL.md content, reference.md, scripts/) are copied
verbatim, so nothing an operator relies on is lost.

Usage
-----
    python scripts/sync-skills.py                    # default curated set
    python scripts/sync-skills.py --all              # every skill in --src
    python scripts/sync-skills.py --only ssh-pentesting,ftp-pentesting
    python scripts/sync-skills.py --src ~/.claude/skills --dst ./skills
    python scripts/sync-skills.py --dry-run
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
import textwrap

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit("PyYAML is required: pip install pyyaml")

# Mirrors third_party/norma/skill/skill.go
MAX_LISTING_CHARS = 8000
MAX_DESC_CHARS = 500
# Target we aim for, leaving headroom for skills added later via the UI.
DESC_TARGET = 170

DEFAULT_SRC = os.path.join(os.path.expanduser("~"), ".claude", "skills")

# Curated set for internal-network engagements: AD/ADCS/Kerberos/relay,
# hosts and pivoting, network services, databases, internal app infra.
# Keep in sync with builtinSkillVisibility in db/db.go.
CURATED = [
    # AD / ADCS / Kerberos / relay
    "offensive-active-directory",
    "ad-acl-abuse",
    "ad-delegation-attack",
    "adcs-certipy-attack",
    "kerberos-pentesting",
    "kerberos-advanced-attack",
    "ldap-pentesting",
    "ntlm-relay-attack",
    "smb-pentesting",
    "winrm-pentesting",
    "rdp-pentesting",
    "windows-dpapi-credential-manager",
    # hosts / pivoting / privesc
    "internal-recon",
    "lateral-movement",
    "credential-key-sweep",
    "post-exploit-linux",
    "post-exploit-windows",
    "linux-privesc-cve-2025-cookbook",
    "backup-share-credential-hunt",
    # network services
    "ssh-pentesting",
    "ftp-pentesting",
    "smtp-pentesting",
    "imap-pop3-pentesting",
    "snmp-pentesting",
    # databases
    "mssql-pentesting",
    "mssql-ad-attack-chain",
    "mysql-pentesting",
    "postgresql-pentesting",
    "oracle-pentesting",
    "redis-pentesting",
    # internal app infra
    "monitoring-stack-rce",
    "jenkins-cicd-attack",
    # cracking / storage / container control planes / tool delivery
    "hash-cracking",
    "storage-share-enum",
    "container-api-attack",
    "tool-delivery",
    "persist-maintain",
    # engagement discipline (evidence standard)
    "pentest-definition-of-done",
]

FRONTMATTER_RE = re.compile(r"^---\r?\n(.*?)\r?\n---\r?\n?", re.S)
SENTENCE_RE = re.compile(r"(?<=[.!?])\s+")


def short_description(text: str, target: int = DESC_TARGET) -> str:
    """Collapse a long trigger description into one compact sentence list.

    Cuts on sentence boundaries only (never on ':' — pentest descriptions are
    dense with lists like "Grafana/Zabbix: ...", and cutting there strips the
    very keywords the model matches on), then extends toward `target` chars on
    a word boundary so short openers keep their subject matter.
    """
    text = " ".join(text.split())
    if len(text) <= target:
        return text

    out = ""
    for part in SENTENCE_RE.split(text):
        candidate = (out + " " + part).strip()
        if len(candidate) > target and out:
            break
        out = candidate

    if len(out) < target:
        rest = text[len(out):].lstrip()
        take = target - len(out) - 1
        if take > 12:
            chunk = rest[:take]
            if len(rest) > take and " " in chunk:
                chunk = chunk.rsplit(" ", 1)[0]
            out = (out + " " + chunk).strip()

    if len(out) > target + 40:
        out = out[: target + 40].rsplit(" ", 1)[0] + "…"
    return out


def split_frontmatter(raw: str):
    m = FRONTMATTER_RE.match(raw)
    if not m:
        return None, raw
    return m.group(1), raw[m.end():]


def _scalar(value) -> str:
    """Render a plain string as a YAML-safe double-quoted scalar.

    JSON string encoding is valid YAML 1.2 double-quoted syntax, and unlike
    SafeDumper it never appends a "..." document-end marker (which silently
    corrupted the frontmatter on the first attempt).
    """
    return json.dumps(str(value), ensure_ascii=False)


def render(name: str, desc: str, extra: dict) -> str:
    lines = ["---", f"name: {_scalar(name)}", f"description: {_scalar(desc)}"]
    for key in ("license", "compatibility"):
        if extra.get(key):
            lines.append(f"{key}: {_scalar(extra[key])}")
    if extra.get("mcps"):
        lines.append("mcps:")
        for item in extra["mcps"]:
            lines.append(f"  - {_scalar(item)}")
    lines.append("---")
    return "\n".join(lines) + "\n"


def sync_one(src_root: str, dst_root: str, skill: str, dry: bool) -> tuple[str, int, str]:
    src = os.path.join(src_root, skill)
    skill_md = os.path.join(src, "SKILL.md")
    if not os.path.isfile(skill_md):
        raise FileNotFoundError(f"{skill_md} not found")

    raw = open(skill_md, encoding="utf-8", errors="replace").read()
    fm_raw, body = split_frontmatter(raw)
    meta = {}
    if fm_raw:
        try:
            meta = yaml.safe_load(fm_raw) or {}
        except yaml.YAMLError as exc:
            print(f"  ! {skill}: invalid YAML frontmatter ({exc}); copying verbatim")
            meta = {}
    full_desc = str(meta.get("description") or "").strip()
    name = str(meta.get("name") or skill).strip()
    desc = short_description(full_desc) if full_desc else f"{skill} pentest methodology."
    if len(desc) > MAX_DESC_CHARS:
        desc = desc[:MAX_DESC_CHARS]

    dst = os.path.join(dst_root, skill)
    if not dry:
        if os.path.isdir(dst):
            shutil.rmtree(dst)
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "*.pyc", ".DS_Store"))
        with open(os.path.join(dst, "SKILL.md"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write(render(name, desc, meta) + body.lstrip("\n"))
    return name, len(desc), desc


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", default=os.environ.get("SKILLS_SRC", DEFAULT_SRC))
    ap.add_argument("--dst", default=os.path.join(os.path.dirname(os.path.dirname(
        os.path.abspath(__file__))), "skills"))
    ap.add_argument("--all", action="store_true", help="sync every skill found in --src")
    ap.add_argument("--only", default="", help="comma-separated subset")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    if not os.path.isdir(args.src):
        sys.exit(f"source skills dir not found: {args.src}")

    if args.only:
        wanted = [s.strip() for s in args.only.split(",") if s.strip()]
    elif args.all:
        wanted = sorted(d for d in os.listdir(args.src)
                        if os.path.isfile(os.path.join(args.src, d, "SKILL.md")))
    else:
        wanted = CURATED

    os.makedirs(args.dst, exist_ok=True)
    print(f"src: {args.src}\ndst: {args.dst}\nskills: {len(wanted)}"
          f"{' (dry run)' if args.dry_run else ''}\n")

    rows, missing = [], []
    for skill in wanted:
        try:
            name, dlen, desc = sync_one(args.src, args.dst, skill, args.dry_run)
        except FileNotFoundError as exc:
            missing.append(f"{skill}: {exc}")
            continue
        rows.append((name, dlen, desc))
        print(textwrap.fill(f"+ {name} ({dlen} chars): {desc}", 110,
                            subsequent_indent="    "))

    # Reproduce the loader's listing budget so a bloated registry is visible now
    # instead of after the first engagement goes name-only.
    used, names_only = 0, False
    for name, _dlen, desc in sorted(rows):
        line = f"\n- {name}: {desc}"
        if not names_only and used + len(line) > MAX_LISTING_CHARS:
            names_only = True
        used += len(line) if not names_only else len(f"\n- {name}")
    print(f"\nlisting budget: ~{used}/{MAX_LISTING_CHARS} chars"
          f"{' — OK' if used < MAX_LISTING_CHARS else ' — OVER, some skills become name-only'}")
    if names_only:
        print("  ! budget exceeded: shorten descriptions or drop skills")
    if missing:
        print("\nmissing sources (skipped):")
        for m in missing:
            print("  - " + m)

    print("\nnext: rebuild the image (docker compose build) and restart; "
          "visibility is seeded into agent_skill_visibility on startup.")
    return 0 if not missing else 1


if __name__ == "__main__":
    raise SystemExit(main())
