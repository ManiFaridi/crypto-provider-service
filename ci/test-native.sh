#!/usr/bin/env bash
# Use only disposable test OpenBao/PostgreSQL/NATS instances: tests create/delete keys.
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
root=${NATIVE_TEST_ROOT:-"$repo/.native-tests"}
root=$(cd "$root" && pwd)
fixture_host=${NATIVE_TEST_HOST:-127.0.0.1}
export VAULT_ADRESS="http://$fixture_host:8200" VAULT_TOKEN=test
export CRYPTO_PROVIDER_HASHICORP_VAULT_ADDRESS=127.0.0.1:50051 CRYPTO_PROVIDER_LOCAL_ADDRESS=127.0.0.1:50052
export CRYPTO_GRPC_ADDR=127.0.0.1:50051 HTTP_HOST=127.0.0.1 HTTP_PORT=18443 METRICS_ADDR=127.0.0.1:18447
export NATS_HOST="nats://$fixture_host:4222" NATS_TOPIC=signer-integration STATUSLIST_TOPIC=status.data
export SDJWT_SERVICE_URL=http://127.0.0.1:18444
export SIGNER_SIGN_URL=http://127.0.0.1:18443/v1/sign DID_RESOLVER=http://127.0.0.1:18446
export STATUSLIST_POSTGRES_HOST="$fixture_host" STATUSLIST_POSTGRES_PORT=5432 STATUSLIST_POSTGRES_DATABASE=status STATUSLIST_POSTGRES_USER=postgres STATUSLIST_POSTGRES_PASSWORD=test STATUSLIST_POSTGRES_PARAMS=sslmode:disable
export STATUSLIST_LISTEN_PORT=18445 STATUSLIST_NATS_URL="$NATS_HOST" STATUSLIST_CREATIONTOPIC=status.data STATUSLIST_SIGNER_URL=http://127.0.0.1:18443 STATUSLIST_SIGNER_TOPIC=signer-integration
wait_http() {
  for attempt in $(seq 1 60); do
    if curl -fsS "$1" >/dev/null 2>&1; then return; fi
    sleep 1
  done
  echo "Fixture failed readiness: $1" >&2
  return 1
}
wait_http "$VAULT_ADRESS/v1/sys/health"
wait_http "http://$fixture_host:8222/healthz"
# Mount once; refuse to reuse an initialized transit mount accidentally.
curl -fsS -X POST -H 'X-Vault-Token: test' -d '{"type":"transit"}' "$VAULT_ADRESS/v1/sys/mounts/transit"
curl -fsS -X POST -H 'X-Vault-Token: test' -d '{"type":"ecdsa-p256"}' "$VAULT_ADRESS/v1/transit/keys/eckey" >/dev/null
curl -fsS -X POST -H 'X-Vault-Token: test' -d '{"type":"ed25519"}' "$VAULT_ADRESS/v1/transit/keys/edkey" >/dev/null
pids=()
cleanup() { for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done; wait || true; }
trap cleanup EXIT
"$root/bin/hashicorp-vault-plugin" > "$root/evidence/vault-plugin.log" 2>&1 & pids+=("$!")
"$root/bin/local-plugin" > "$root/evidence/local-plugin.log" 2>&1 & pids+=("$!")
for port in 50051 50052; do
  ready=false
  for attempt in $(seq 1 30); do
    if (echo >/dev/tcp/127.0.0.1/"$port") 2>/dev/null; then ready=true; break; fi
    sleep 1
  done
  if [ "$ready" != true ]; then echo "Crypto plugin unavailable on $port" >&2; exit 1; fi
done
"$root/bin/jwk-resolver" > "$root/evidence/resolver.log" 2>&1 & pids+=("$!")
"$root/bin/status" > "$root/evidence/status.log" 2>&1 & pids+=("$!")
"$root/bin/signer" > "$root/evidence/signer.log" 2>&1 & pids+=("$!")
# Keep PORT local to Node; envconfig may otherwise reuse it as the SQL port.
PORT=18444 node "$root/src/sd-jwt-service/dist/server.js" > "$root/evidence/sdjwt.log" 2>&1 & pids+=("$!")
for path in '18443/readiness' '18444/isAlive' '18445/health' '18446/health'; do wait_http "http://127.0.0.1:$path"; done
cd "$repo"
# The packages share key namespaces. Run serially; never cache acceptance results.
if [ "$#" -eq 0 ]; then set -- ./...; fi
go test -mod=mod -race -count=1 -p 1 -timeout=5m -json "$@" 2>&1 | tee "$root/evidence/go-test.jsonl"
