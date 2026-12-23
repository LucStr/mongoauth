# mongoauth

Provider-agnostic MongoDB proxy: OIDC token over HTTPS → profiles from `MongoRole` / `MongoRoleBinding` YAML, narrowed by the token's authorization_details → the profile's fixed upstream user → bytes copied. Read `GLOSSARY.md` for the terms and `docs/adr/` before changing behaviour; `docs/config.md` is the config reference.

- `cmd/mongoauth` CLI, service install and the end-to-end tests · `internal/proxy` serve: HTTP API, upgrade, limits, profile checks, gauges · `internal/topology` which member serves reads and writes, and cuts · `internal/upstream` members: SRV, polls, SCRAM, access check · `internal/wire` the first message, its answer and client metadata · `internal/api` HTTP contract · `internal/config` serve config and credentials file · `internal/rbac` rules, profiles, lint and reload · `internal/token` JWT verification · `internal/connect` the connector: connect.yaml, listeners, browser login, keychain, token file, `ls` · `internal/telemetry` OTel setup and logger · `internal/mongotest` replica set and issuer for tests.
- Nothing deployment-specific in code, tests, examples or commit messages (ADR 0003); examples use `example.com`.
- Token verification, rules and connector code are copied from chauth and pgauth (ADR 0006): a fix there may be needed here, and the other way round.
- `go test ./...` needs Docker on Linux: it runs a three-node replica set on the host's network. No mocks of MongoDB. `-short` skips those tests. `MONGOAUTH_TEST_MONGO=9.0` picks another image tag. The PyMongo and Node tests skip unless `internal/mongotest/clients` is installed; `MONGOAUTH_TEST_CLIENTS=1` turns the skip into a failure.
- `examples/mongodb-setup.js` is the upstream setup; the tests run it as is.
- Alerts read the gauge names in `internal/proxy/server.go`; renaming one silences its alert without an error.
- A state of serve that passes by itself answers 503, never 400, 401, 403 or 404, which clients take as final (ADR 0007). Only a person's own connection limit answers 429.
- Comments: at most two lines, and only where a reader without it would write a bug. No references to tickets, chats or how the code got here.
- Commits and PR titles are conventional commits. `gofmt`, `go vet`, `staticcheck` and `go test -race` gate CI. Releases are tags `vX.Y.Z`; tags are never moved.
- Never log or trace tokens, passwords, SCRAM messages, commands or the text of MongoDB's errors.
