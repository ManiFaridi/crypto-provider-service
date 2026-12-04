#!/usr/bin/env bash
set -euo pipefail
repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
root=${NATIVE_TEST_ROOT:-"$repo/.native-tests"}
mkdir -p "$root/src" "$root/bin" "$root/evidence"
root=$(cd "$root" && pwd)
fetch() {
  local name=$1 repository=$2 revision=$3 destination="$root/src/$1"
  if [ ! -d "$destination/.git" ]; then git init -q "$destination"; fi
  git -C "$destination" fetch --quiet --depth=1 "https://github.com/$repository.git" "$revision"
  git -C "$destination" checkout --quiet --detach FETCH_HEAD
  test "$(git -C "$destination" rev-parse HEAD)" = "$revision"
  printf '%s %s %s\n' "$name" "$repository" "$revision" >> "$root/evidence/dependencies.txt"
}
: > "$root/evidence/dependencies.txt"
fetch hashicorp-vault-plugin eclipse-xfsc/crypto-provider-hashicorp-vault-plugin 1317eb9c24679f8060b10afaf72e96ce87017e7d
fetch local-plugin eclipse-xfsc/crypto-provider-local-plugin d10d1e7e5f21073aa48f53db27316e15671add6c
# Functional interoperability fixes in the companion PRs, pinned for review.
fetch statuslist-service ManiFaridi/statuslist-service d03bdd99c1c1a7f2fb8a3119707a8aff053720ce
fetch sd-jwt-service ManiFaridi/sd-jwt-service b092c962c9a6bd2c9959aa3de990872b889008f8
for provider in hashicorp-vault local; do
  (cd "$root/src/$provider-plugin" && go build -mod=mod -p 1 -o "$root/bin/$provider-plugin" ./cmd/server)
done
(cd "$root/src/statuslist-service" && go build -mod=mod -p 1 -o "$root/bin/status" .)
(cd "$root/src/sd-jwt-service" && npm ci --ignore-scripts --no-audit --fund=false && npm run build)
(cd "$repo" && go build -mod=mod -p 1 -o "$root/bin/signer" ./cmd/signer && go build -mod=mod -p 1 -o "$root/bin/jwk-resolver" ./integration/cmd/jwk-resolver)
go version >> "$root/evidence/dependencies.txt"
node --version >> "$root/evidence/dependencies.txt"
