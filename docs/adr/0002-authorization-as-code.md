# Access is decided from role-binding files, and the last valid set wins

serve decides which profiles a holder may open from `MongoRole` / `MongoRoleBinding` YAML shaped like Kubernetes RBAC, matched against the token's user and groups. Access lives in reviewed files next to the deployment.

Validation is `mongoauth lint` in CI plus last-valid-wins at runtime: serve rereads the directory, waits until two reads agree, and never replaces a live set with one that fails. An empty file, and a directory that is missing or holds no rule file, are rejected for the same reason: a lost mount must not read as "nobody has access". To deny everyone, keep roles without bindings.

There are no built-in roles. The served databases are listed only in the credentials file, next to the logins they need, so that one list decides both. lint must work where that file does not exist, so it checks a row's shape and whether serve can enforce it; serve alone rejects a row for a database it does not serve.
