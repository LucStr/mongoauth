# mongoauth

mongoauth lets people and programs reach MongoDB with a short-lived OIDC access token instead of a database password. A client connects to a local port; the connector adds the token; serve verifies it, decides from Kubernetes-style role bindings what the holder may do, logs in to MongoDB as the fixed user for that kind of access and passes the traffic through.

It is tested with mongosh, PyMongo and the Node.js driver on self-hosted replica sets of MongoDB 8.0 and 9.0. It is built to work with Atlas too, which has no automated test.

```
mongosh / driver ──▶ mongoauth connect ──TLS, token──▶ mongoauth serve ──TLS, SCRAM──▶ mongod
  (localhost,          (laptop or agent)                (checks token and bindings,
   no password)                                          holds the passwords)
```

Siblings: [pgauth](https://github.com/LucStr/pgauth) for Postgres, [chauth](https://github.com/LucStr/chauth) for ClickHouse.

## What you get

- **Two kinds of access:** `read` on every served database, and `write:<db>` on one. Each is a *profile* with its own MongoDB user, so MongoDB enforces it, not the proxy.
- **Attribution:** mongod's log, profiler and `$currentOp` show `<user>/<application>`, and serve logs the person with mongod's connection id.
- **Reads stay off the primary:** they go to one pinned, healthy secondary; writes go to the primary, also after a failover. A read can still reach a member for some seconds after it was elected primary ([ADR 0009](docs/adr/0009-one-pinned-secondary.md)).
- **Reasons, not timeouts:** a refusal reaches the client as a MongoDB error that says why.

## What it is not

- **Not finer than a profile.** A collection, a single verb or reading one database cannot be enforced, so such rules are refused.
- **Not a command firewall.** Commands are never read or logged.
- **Not a wall between holders of the same profile.** They share one MongoDB user and can see and end each other's operations ([ADR 0001](docs/adr/0001-fixed-profiles.md)).

## Quickstart: on a laptop

```
mongoauth env add prod mongoauth.example.com   # writes connect.yaml, logs in through the browser
mongoauth connect                              # or: mongoauth service install
mongoauth ls                                   # what you may open, with the local URIs
mongosh 'mongodb://127.0.0.1:27117/?directConnection=true&maxPoolSize=10&serverSelectionTimeoutMS=5000'
```

The refresh token goes into the OS keychain. An agent uses a token file instead, and can have a `write:<db>` listener next to the reading one: see [`examples/connect.yaml`](examples/connect.yaml). Every process that can reach a local port gets your access, other accounts on the same machine included: do not run the connector on a shared host.

## Quickstart: on a server

1. Create one MongoDB user per profile, with your own databases and long random passwords, and write the [credentials file](docs/config.md#credentials-file). On a self-hosted replica set, adapt and run [`examples/mongodb-setup.js`](examples/mongodb-setup.js). Atlas has no `createUser` or `createRole` command: create the same users and custom roles through its Admin API, its Terraform provider or its UI.
2. Write the serve config ([`examples/config.yaml`](examples/config.yaml)) and the rules ([`examples/rbac`](examples/rbac)), and check them: `mongoauth lint --config config.yaml rbac/`.
3. Run it, as **one replica**:

```
docker run -v /etc/mongoauth:/etc/mongoauth -p 8443:8443 -p 127.0.0.1:8080:8080 \
  ghcr.io/lucstr/mongoauth:v0.1.0 serve --config /etc/mongoauth/config.yaml
```

The health port has no authentication, and `/readyz` names members and failed checks: keep it private. The image runs as uid 65532 and needs no writable filesystem. `GET :8080/readyz` answers 200 once every profile's user has logged in and holds exactly the expected rights, or after 2 minutes if at least one has; the others are refused until they pass. Roll out with the old process still running until the new one is ready, and check `mongoauth.profile.ok` or its log before you stop the old one: after 2 minutes it is also ready with some profiles refused. A rollout cuts open connections, and while both processes take connections a pool can span two secondaries and lose a cursor. If that matters more than a short outage, stop the old one first.

Binaries for macOS and Linux (amd64, arm64) are attached to each [release](https://github.com/LucStr/mongoauth/releases). On macOS download them with `curl`, or run `xattr -d com.apple.quarantine mongoauth`.

## Access rules

```yaml
apiVersion: mongoauth.dev/v1alpha1
kind: MongoRole
metadata: {name: orders-write}
spec:
  rows:
    - {identifier: orders/*, actions: [write]}
---
apiVersion: mongoauth.dev/v1alpha1
kind: MongoRoleBinding
metadata: {name: alice-orders-write}
spec:
  roleRef: {kind: MongoRole, name: orders-write}
  subjects: [{kind: User, name: alice@example.com}]
```

A token carries rows of the same shape in its `authorization_details` claim, and access is what both give. A token without the claim is refused.

## Security notes

- MongoDB passwords exist only in serve's credentials file. Tokens, passwords, commands and the text of MongoDB's errors are never logged or traced.
- The token is checked when a connection opens. A write connection ends with its token; a read lasts up to `maxConnectionAge` (12 h), so a revoked binding stops new connections once serve has reloaded the rules (every 10 s, and never while the changed rules are rejected), and open reads later.
- A token is a bearer token: whoever has it can use it until it expires.
- `write:<db>` includes creating a collection by inserting into it and replacing one with `$out`. Drops, renames and index changes are refused.
- Upstream TLS is always on and verified. SCRAM-SHA-256 verifies that the server knows the password too.
- The connector listens only on loopback addresses and never runs a configured command.

Reference: [`docs/config.md`](docs/config.md). Decisions: [`docs/adr`](docs/adr). Vocabulary: [`GLOSSARY.md`](GLOSSARY.md).

## Development

```
go test -race ./...          # needs Docker on Linux; -short does not
```

To include the driver tests, run `npm ci` and `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt` in `internal/mongotest/clients`.

## License

Apache-2.0; see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE).
