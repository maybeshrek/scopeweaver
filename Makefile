# Convenience targets for local development. CI invokes the underlying commands
# directly; see .github/workflows/ci.yml and CONTRIBUTING.md.

.PHONY: test-db skills wordlists tools-win

# Copy the external pentest skill library into ./skills (bind-mounted into the
# image) and rewrite the frontmatter descriptions so the loader's 8000-char
# listing budget is respected. Re-run after editing skills on the source side,
# then rebuild/restart the container. See docs/INTERNAL-PENTEST.md.
skills:
	python scripts/sync-skills.py

# Run the database-backed Go suites against a throwaway PostgreSQL database that
# scripts/test-db.sh creates and drops. It never touches the live/production
# database, and refuses to run if SCOPEWEAVER_TEST_DSN points at the live DB. Override
# TEST_DB_ROLE / TEST_DB_HOST / TEST_DB_NAME to match your local PostgreSQL.
# See docs/VERIFICATION.md ("Running database-backed tests").
test-db:
	./scripts/test-db.sh

# Fetch SecLists + rockyou into ./loot/wordlists (bind-mounted at /app/loot).
# Wordlists are not baked into the image; run this once per host.
wordlists:
	./scripts/fetch-wordlists.sh

# Fetch Windows PE/PowerShell tooling into ./loot/tools-win (git-ignored, outside
# the image). See docs/WINDOWS-TOOLS.md for AV notes.
tools-win:
	./scripts/fetch-tools-win.sh
