#!/usr/bin/env bash
# End-to-end test: starts the Worker locally (DEV_MODE, throwaway D1 state) and runs the
# .NET end-to-end suite against it. Needs Node, the .NET 10 SDK and OpenSSL.
set -euo pipefail
export WRANGLER_SEND_METRICS=false
cd "$(dirname "$0")/.."
STATE="$(mktemp -d)"
PORT="${PCA_E2E_PORT:-8787}"
cleanup() { [[ -n "${DEV_PID:-}" ]] && kill -- "-$DEV_PID" 2>/dev/null || true; sleep 1; rm -rf "$STATE"; }
trap cleanup EXIT

npm run --silent build:portal
npx wrangler d1 migrations apply private-ca --local --persist-to "$STATE" >/dev/null
# Throwaway wrap key for the OCSP responder (local only).
setsid npx wrangler dev --port "$PORT" --ip 127.0.0.1 --persist-to "$STATE" \
  --var "OCSP_WRAP_KEY:$(openssl rand -base64 32)" --var "PUBLIC_BASE_URL:http://localhost:$PORT" --var "PORTAL_ORIGIN:http://localhost:$PORT" \
  >"$STATE/dev.log" 2>&1 &
DEV_PID=$!
for _ in $(seq 1 60); do
  curl -fsS "http://localhost:$PORT/api/public/info" >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS "http://localhost:$PORT/api/public/info" >/dev/null || { cat "$STATE/dev.log"; exit 1; }

PCA_E2E_URL="http://localhost:$PORT" dotnet test ../tests/PrivateCa.E2E --logger "console;verbosity=normal"
