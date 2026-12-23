// Upstream users mongoauth needs for the served databases catalog and orders, on a self-hosted replica
// set; Atlas has none of these commands. Run it once with mongosh as an administrator, with your own databases and passwords; the tests run this file as is.
const databases = ["catalog", "orders"];
const admin = db.getSiblingDB("admin");

// One user reads every served database, with the built-in read role and nothing else.
admin.createUser({
  user: "mongoauth-read",
  pwd: "example-read-password",
  roles: databases.map((name) => ({ role: "read", db: name })),
  mechanisms: ["SCRAM-SHA-256"],
});

// One user per database writes that database, with exactly these actions: serve refuses more or fewer.
for (const name of databases) {
  admin.createRole({
    role: `mongoauthWrite-${name}`,
    privileges: [
      {
        resource: { db: name, collection: "" },
        actions: ["find", "insert", "update", "remove", "listCollections", "listIndexes"],
      },
    ],
    roles: [],
  });
  admin.createUser({
    user: `mongoauth-write-${name}`,
    pwd: `example-write-${name}-password`,
    roles: [`mongoauthWrite-${name}`],
    mechanisms: ["SCRAM-SHA-256"],
  });
}
