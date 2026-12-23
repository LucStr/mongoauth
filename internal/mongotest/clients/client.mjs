// Usage: node client.mjs <uri> read|write|transaction|refused; prints one result line.
import { MongoClient } from "mongodb";

const [uri, action] = process.argv.slice(2);
const client = new MongoClient(uri, { compressors: ["zlib"], appName: "nightly report" });
try {
  const db = client.db("orders");
  if (action === "read") {
    let n = 0;
    for await (const _ of db.collection("items").find().batchSize(500)) n++;
    console.log(n);
  } else if (action === "write") {
    const done = await db.collection("node").insertOne({ by: "node" });
    console.log(done.acknowledged ? "acknowledged" : "lost");
  } else if (action === "transaction") {
    await client.withSession((session) =>
      session.withTransaction(async () => {
        await db.collection("node_tx").insertOne({ n: 1 }, { session });
        await db.collection("node_tx").insertOne({ n: 2 }, { session });
      }),
    );
    console.log("committed");
  } else {
    await client.db("admin").command({ ping: 1 });
    console.log("not refused");
  }
} catch (e) {
  console.log("refused:", e.message);
} finally {
  await client.close();
}
