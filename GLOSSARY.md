# mongoauth

Scoped access to MongoDB: who may read, and who may write which database, decided by the proxy from role bindings and enforced by MongoDB through one fixed user per kind of access.

## Language

**mongoauth**:
The proxy that accepts a database token over HTTPS, upgrades the connection to MongoDB's protocol and logs in upstream.
_Avoid_: mongo proxy, gateway

**Database token**:
A short-lived OIDC access token for mongoauth's audience that proves who the holder is and carries authorization details.
_Avoid_: JWT, credential, password

**Profile**:
One of the fixed kinds of access a connection can have: `read` on every served database, or `write:<db>` on one.
_Avoid_: role, scope, mode

**Profile user**:
The MongoDB user a profile logs in as. Everyone on a profile shares it.
_Avoid_: temp user, service account

**Profile check**:
Logging in as a profile user and comparing what it holds with what the profile promises. A profile is open while its last check passed.
_Avoid_: self-test, health check

**Served database**:
A database in the credentials file's `databases`; the one list for reading and writing.
_Avoid_: allowed database

**Row**:
One RFC 9396 row, `{identifier, actions}`, in a `MongoRole` and in a token. mongoauth can enforce `read` or `write` on `*` and `write` on `<db>/*`.
_Avoid_: grant, permission

**Role binding**:
A `MongoRoleBinding` that gives one `MongoRole`'s rows to users and groups named in the token.
_Avoid_: assignment, membership

**Member**:
One mongod of the replica set, named by host and port. Logs call it `node`.
_Avoid_: server, replica

**Pinned secondary**:
The one secondary that all read connections go to.
_Avoid_: read replica, preferred node

**Cut**:
Closing both sockets of an open connection: its member changed role, the pin moved, its profile failed, its time is over or serve stops.
_Avoid_: kill, kick

**Cutoff**:
The moment a connection must end: `maxConnectionAge` after it opened, and for a write connection its token's expiry if that is earlier.
_Avoid_: timeout, TTL

**First message**:
The client's hello, the only message serve and the connector read.
_Avoid_: handshake (that is TLS, or the whole sequence)

**Connector**:
The local program (`mongoauth connect`) that gets tokens and lets any MongoDB client reach serve through `localhost`.
_Avoid_: agent, local proxy

**Listener**:
A loopback address of the connector, bound to one environment and one profile.
_Avoid_: endpoint

**Environment**:
One mongoauth deployment a connector reaches, such as prod or test, with its own server and token source.
_Avoid_: context, cluster
