#!/usr/bin/env bash
# Rolls the engine back to the image recorded as previous by scripts/deploy.sh.
# Usage:
#   scripts/rollback.sh                          roll back the image only
#   scripts/rollback.sh pre-deploy-<tag>.db      also restore the database from that backup
# Migrations are forward-only, so restore a backup whenever the previous image cannot read the
# current schema. The restore replaces the database file atomically inside the data volume.
set -euo pipefail
cd "$(dirname "$0")/.."

[ -s .deploy/previous_tag ] || { echo "no previous deployment is recorded in .deploy/previous_tag" >&2; exit 1; }
previous="$(cat .deploy/previous_tag)"

docker compose stop infra

if [ -n "${1:-}" ]; then
  IMAGE_TAG="$previous" docker compose run --rm --no-deps --entrypoint sh infra -c \
    "cp '/data/$1' /data/infra.db.restore && mv /data/infra.db.restore /data/infra.db && rm -f /data/infra.db-wal /data/infra.db-shm"
  echo "database restored from $1"
fi

IMAGE_TAG="$previous" docker compose up -d
echo "$previous" > .deploy/current_tag

for _ in $(seq 1 30); do
  if docker compose exec -T infra /usr/local/bin/aigameria-infra healthcheck; then
    echo "rolled back to $previous and ready"
    exit 0
  fi
  sleep 2
done

echo "rolled back to $previous but it is not ready after 60 seconds" >&2
exit 1
