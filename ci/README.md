# Native Go integration tests

The Go test workflow builds the real Signer, HashiCorp Vault and local crypto
plugins, Status service and SD-JWT service. It runs the complete Go suite with
the race detector against disposable OpenBao, PostgreSQL and NATS instances.
The HTTP DID adapter uses Signer's native did:jwk resolver; it does not invent
keys or verification verdicts. HTTP handlers in the integration client call
the actual Signer service implementation.

Use Go 1.26.11, Node 22.23.5, git, Bash and curl. Start fresh test instances
matching `.github/workflows/test.yml`, then run:

```sh
bash ci/build-native-fixtures.sh
bash ci/test-native.sh
```

Ports 50051, 50052 and 18443 through 18447 must be free. `NATIVE_TEST_ROOT`
overrides the build/evidence directory; `NATIVE_TEST_HOST` overrides the host
for the three disposable infrastructure services. The test token and database
password are both `test`. Never point this harness at retained environments:
the suite creates and deletes crypto namespaces. Recreate OpenBao before a
second run; setup refuses an existing transit mount. PostgreSQL must have the
`status` database ready. NATS must expose monitoring on port 8222.

Dependency revisions are pinned in the build script and recorded with the
toolchain in `evidence/dependencies.txt`. Status uses eclipse-xfsc/statuslist-service#18
and SD-JWT uses eclipse-xfsc/sd-jwt-service#35 via their public source forks.
Update these pins after the corresponding upstream merges. No production
images or private registry credentials are required. The workflow retains
service logs and JSON test events, including failures, as an artifact.
