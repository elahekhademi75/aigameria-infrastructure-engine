#!/usr/bin/env bash
# Writes a consistent copy of the database (SQLite VACUUM INTO, safe while the service runs)
# into ./backups on the host. Run from the repository root.
set -euo pipefail
cd "$(dirname "$0")/.."

name="manual-$(date -u +%Y%m%dT%H%M%SZ).db"
docker compose exec -T infra /usr/local/bin/aigameria-infra backup "/data/$name"
mkdir -p backups
docker compose cp "infra:/data/$name" "backups/$name"
echo "backup written to backups/$name"
