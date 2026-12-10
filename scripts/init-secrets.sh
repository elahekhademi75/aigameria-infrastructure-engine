#!/usr/bin/env bash
# Creates the secret files that docker-compose.yml mounts at /run/secrets. Existing non-empty files
# are kept, so running this again never rotates a key. Run from the repository root.
set -euo pipefail

dir="${1:-secrets}"
key_id="${VAULT_ACTIVE_KEY_ID:-k1}"
umask 077
mkdir -p "$dir"
chmod 700 "$dir"

if [ ! -s "$dir/vault_keys.txt" ]; then
  printf '%s:%s\n' "$key_id" "$(openssl rand -base64 32)" > "$dir/vault_keys.txt"
  echo "created $dir/vault_keys.txt (vault key id $key_id)"
fi

if [ ! -s "$dir/aigameria_webhook_secret.txt" ]; then
  openssl rand -hex 32 > "$dir/aigameria_webhook_secret.txt"
  echo "created $dir/aigameria_webhook_secret.txt"
fi

for name in email_api_token browser_runner_token; do
  [ -f "$dir/$name.txt" ] || : > "$dir/$name.txt"
done

echo "secrets ready in $dir. Add the Postmark server token and the browser runner token there when you use those features."
