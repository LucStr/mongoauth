# A proxy with one fixed upstream user per profile

mongoauth lets people and programs reach MongoDB with a short-lived OIDC token instead of a password. pgauth and chauth create a temporary database user per person; a managed MongoDB service such as Atlas has no `createUser` command, so that is not possible here. Instead there is a fixed set of upstream users, one per *profile*: `read` reads every served database, `write:<db>` writes one. serve picks the user from what the holder may do and logs in as it with SCRAM-SHA-256. The passwords stay in serve.

The person is still visible: serve puts `<user>/` in front of the client's application name, which mongod shows in its log, its profiler and `$currentOp`, and logs the person with mongod's connection id.

Accepted limits:

- Everyone on a profile is one MongoDB user. Holders of the same profile can see and end each other's operations and cursors.
- serve does not read commands after the login, so a client can `logout` and log in as another MongoDB user whose password it has. The log then still names the person who opened the connection.
- Rights finer than a profile (a collection, one verb, reading some databases) cannot be enforced, so they are refused instead of rounded ([0007](0007-rows-decide-and-are-required.md)).
- `write:<db>` is not "documents only": `insert` creates a missing collection and `$out` replaces one. Dropping, renaming and changing indexes are refused.

Rejected: MongoDB's own OIDC login, which MongoDB Community does not have and which leaves the choice of node to the client, so readers could not be kept off the primary; a user per person, which needs `createUser`; reading every command in the proxy to enforce finer rules, which would make mongoauth a second, incomplete implementation of MongoDB's authorization.
