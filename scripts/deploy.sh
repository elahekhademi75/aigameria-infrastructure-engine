#!/usr/bin/env bash
# Builds and starts the engine on this host with Docker Compose v2, then waits for readiness.
# Prerequisites: .env (from .env.example), secrets/ (from scripts/init-secrets.sh).
# Before a redeploy, a database backup is written to the data volume as pre-deploy-<tag>.db, and
# .deploy/ records the previous and current image tags for scripts/rollback.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

[ -f .env ] || { echo "missing .env: copy .env.example and fill it in" >&2; exit 1; }
[ -s secrets/vault_keys.txt ] || { echo "missing secrets/vault_keys.txt: run scripts/init-secrets.sh" >&2; exit 1; }

tag="$(git rev-parse --short HEAD 2>/dev/null || date -u +%Y%m%dT%H%M%SZ)"
mkdir -p .deploy

if [ -n "$(docker compose ps -q infra)" ]; then
  docker compose exec -T infra /usr/local/bin/aigameria-infra backup "/data/pre-deploy-$tag.db"
  if [ -f .deploy/current_tag ]; then
    cp .deploy/current_tag .deploy/previous_tag
  fi
fi

IMAGE_TAG="$tag" docker compose up -d --build
echo "$tag" > .deploy/current_tag

for _ in $(seq 1 30); do
  if docker compose exec -T infra /usr/local/bin/aigameria-infra healthcheck; then
    echo "deployed $tag and ready"
    exit 0
  fi
  sleep 2
done

echo "deployed $tag but it is not ready after 60 seconds; run scripts/rollback.sh" >&2
exit 1
