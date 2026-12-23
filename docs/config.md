# Configuration

mongoauth has two config files: the serve config (`mongoauth serve --config`) and `connect.yaml`, read by the connector on a laptop or in an agent's runtime. serve also reads a credentials file and a directory of rules. Unknown keys are refused in the configs and the rules.

## Serve config

Every key with its default: [`examples/config.yaml`](../examples/config.yaml).

| Key | Default | Meaning |
| --- | --- | --- |
| `listen.http` / `listen.health` | `:8443` / `:8080` | HTTPS, and plain HTTP health (`""` disables it) |
| `accessHelp` | none | appended to every "no binding grants it" refusal |
| `cliClientId` | none | the public OIDC client people log in with, listed in `oidc.allowedClients`; without it `mongoauth env add` is refused |
| `tls.certFile`, `tls.keyFile` | required | the listener's certificate, reread when it changes |
| `oidc.issuer`, `oidc.audience` | required | token issuer (https, or http on a loopback address) and audience |
| `oidc.allowedClients` | required, non-empty | clients whose tokens are accepted |
| `oidc.usernameClaim` / `groupsClaim` / `clientIdClaim` | `email` / `groups` / `client_id` | claim names; the client id falls back to `azp` |
| `oidc.usernameCaseInsensitive` | `true` | compare `User` subjects ignoring case |
| `oidc.groupsPrefix` | none | prepended to every group before bindings are matched |
| `oidc.detailsType` | `mongodb` | the row type read; rows of other types are skipped |
| `rbac.dir` / `rbac.reloadInterval` | required / `10s` | the rules, reread on change |
| `limits.maxConnectionAge` | `12h` | every connection is cut after this; a write connection also when its token expires |
| `limits.maxConnectionsPerUser` | `200` | open connections per subject; one more is 429 |
| `limits.maxConnections` | `1024` | open connections in total, upgraded ones included; one more is closed at once |
| `limits.maxPreAuthConnections` / `maxPreAuthConnectionsPerIP` | `512` / `0` (off) | connections that are not admitted yet; keep the second off behind a load balancer that rewrites source addresses |
| `limits.handshakeTimeout` / `preAuthMaxBytes` | `10s` / `65536` | TLS plus request, the answer, and again the client's first message |
| `instances` | required, exactly one | |
| `instances[].name` | required | a label |
| `instances[].uri` | required | `mongodb+srv://<host>` or `mongodb://<host:port>,…` naming every member; no login, database or options. TLS is always on and verified |
| `instances[].credentialsFile` | required | [below](#credentials-file) |
| `instances[].caFile` | system roots | a PEM file to trust instead |

SRV targets must share the SRV name's parent domain.

## Credentials file

```json
{"databases": ["catalog", "orders"],
 "users": {"read": {"username": "mongoauth-read", "password": "…"},
           "write:catalog": {"username": "mongoauth-write-catalog", "password": "…"},
           "write:orders": {"username": "mongoauth-write-orders", "password": "…"}}}
```

`databases` is the one list of served databases. The file is read once at start: restart serve after a rotation. A profile without a login stays closed and does not keep the others from serving. [`examples/mongodb-setup.js`](../examples/mongodb-setup.js) creates the users.

## Rules

Kinds `MongoRole` and `MongoRoleBinding`, apiVersion `mongoauth.dev/v1alpha1`; see [`examples/rbac`](../examples/rbac).

| Row | Opens |
| --- | --- |
| `{identifier: "*", actions: [read]}` | `read` |
| `{identifier: "*", actions: [write]}` | `read` and every `write:<db>` |
| `{identifier: "<db>/*", actions: [write]}` | `write:<db>` |

Every other row (a collection, some verbs, reading one database, `[]`) is refused, by lint and by serve. Bindings add up. There are no built-in roles.

`mongoauth lint [--config config.yaml] <dir>` checks the rules, and the config, offline. It never opens a file the config names, so it cannot know the served databases; serve rejects a rule for a database it does not serve. serve is not ready until a valid set loads, and keeps the last valid set when a change is rejected.

## Authorization details

Every token must carry the `authorization_details` claim (RFC 9396):

```json
[{"type": "mongodb", "locations": ["https://mongodb.example.com"], "identifier": "*", "actions": ["read"]},
 {"type": "mongodb", "locations": ["https://mongodb.example.com"], "identifier": "orders/*", "actions": ["write"]}]
```

`locations` must be exactly the audience. Inside one level the most specific row wins; a profile opens only when bindings and token both cover it completely ([ADR 0007](adr/0007-rows-decide-and-are-required.md)).

## HTTP API

| Request | Answer |
| --- | --- |
| `GET /v1/connect?profile=read` or `write:<db>`, `Authorization: Bearer`, `Connection: Upgrade`, `Upgrade: mongodb` | 101, then MongoDB's protocol |
| `GET /v1/access`, `Authorization: Bearer` | `{"profiles": ["read", "write:orders"]}`, `[]` when the token opens nothing |
| `GET /.well-known/mongoauth` | `{"url", "issuer", "audience", "details_type", "cli_client_id", "databases", "access_help"}` |
| `GET /ping` | `Ok.` |

Refusals are `{"error": "mongoauth: …"}`:

| Status | Meaning | Code after the upgrade |
| --- | --- | --- |
| 400 | bad profile, or a database that is not served | 2 `BadValue` |
| 401 | token missing, expired or not for mongoauth | 18 `AuthenticationFailed` |
| 403 | no binding, or the token's rows do not cover the profile | 13 `Unauthorized` |
| 426 | `/v1/connect` without the upgrade headers | |
| 429 | `maxConnectionsPerUser` reached | 365 `TemporarilyUnavailable` |
| 503 | passes by itself: keys, rules, members, a profile's check, or serve is stopping | 6 `HostUnreachable` |

After the upgrade, and always through the connector, a refusal answers the client's first message with `ok: 0`, that code and the reason. While any profile the token allows is unavailable, `/v1/access` is a 503, so a 200 list is complete.

## Readiness and profile checks

`GET /readyz` on the health port turns 200 once signing keys, rules and every profile's check have passed, or after 2 minutes when at least one profile's has. The process then stays ready. A profile that is still closed is refused with 503. Until it is ready, the answer names what is missing; why a member does not answer (a certificate, a firewall) is in the log line `node does not answer`. `GET /healthz` answers while the process runs.

A check logs in as the profile's user and compares `connectionStatus`: for `read` exactly the built-in `read` role on each served database and no other role; for `write:<db>` exactly `find`, `insert`, `update`, `remove`, `listCollections` and `listIndexes` on that database. It repeats every 10 minutes. After three rejections in a row an open profile closes and its connections are cut; the first pass opens it again. Only a refused login, a missing right or a mismatch counts; a member that cannot be reached or is changing role is retried.

## Telemetry

serve logs JSON to stdout: one `connect` line per decision with the person, profile, node and mongod's connection id, and one `disconnect` line with the reason, duration and bytes. MongoDB's errors are logged as the command and the numeric code only. With the standard `OTEL_EXPORTER_OTLP_*` variables set, logs, spans and metrics also go out over OTLP as service `mongoauth`. These gauges are exported on every collection:

| Gauge | Value |
| --- | --- |
| `mongoauth.rbac.rejected` | 1 while the last rules change is rejected |
| `mongoauth.profile.ok` per `mongoauth.profile` | 1 while the profile is open |
| `mongoauth.secondary.healthy` | 1 while a secondary is selected for reads |

## Shutdown

On SIGTERM or SIGINT serve stops accepting, gives plain requests 5 s and cuts every upgraded connection.

## Connect config

`mongoauth connect` reads `--config`, else `$MONGOAUTH_CONFIG`, else `<user config dir>/mongoauth/connect.yaml`; example: [`examples/connect.yaml`](../examples/connect.yaml). A launcher that keeps the file elsewhere, such as `/etc/mongoauth/connect.yaml`, sets `$MONGOAUTH_CONFIG` itself; neither the binary nor the image has such a default.

- `environments.<env>.server`: serve's `https://` URL; `serverCA`: a PEM file to trust instead of the system roots, also at the top level.
- `environments.<env>.token`: `login: browser` with `issuer`, `clientId`, `resource`, `authorizationDetails` and optionally `scope`; or `file` with `field` (the JSON field; without it the file is the raw token) and `statusFile`, whose text explains a missing or expired token to the client.
- `listeners: [{listen, env, profile}]`: numeric loopback addresses with a port other than 27017, each used once.
- A stored login belongs to the environment's name, issuer, client, `resource`, `scope` and `authorizationDetails`. Changing one of them needs a new login, since a refresh token keeps its grant; run `mongoauth logout <env>` before you edit them, or the old login stays in the keychain.
- `callbackPort` (default `8250`): loopback port of the browser login redirect; `0` picks a free one.

The URI of a listener is `mongodb://<listen>/?directConnection=true&maxPoolSize=10&serverSelectionTimeoutMS=5000`; `mongoauth connect` logs it and `mongoauth ls` prints it.

`mongoauth env add <name> <host[:port]>` (port 8443 when left out) writes an environment that reads, from the server's discovery, with a listener on `--listen` or the first free port from 27117. An environment that reads a token file or names another issuer is replaced only with `--force`. It then logs in, unless `--no-login`. Restart a running `mongoauth connect` afterwards.
