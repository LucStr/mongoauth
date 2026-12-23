"""Usage: client.py <uri> read|write|transaction|refused; prints one result line."""
import sys

import pymongo
from pymongo.errors import PyMongoError

uri, action = sys.argv[1:]
client = pymongo.MongoClient(uri, compressors="zlib", appname="nightly report")
try:
    items = client.orders.items
    if action == "read":
        print(sum(1 for _ in items.find().batch_size(500)))
    elif action == "write":
        done = client.orders.pymongo.insert_one({"by": "pymongo"})
        print("acknowledged" if done.acknowledged else "lost")
    elif action == "transaction":
        with client.start_session() as session, session.start_transaction():
            client.orders.pymongo_tx.insert_one({"n": 1}, session=session)
            client.orders.pymongo_tx.insert_one({"n": 2}, session=session)
        print("committed")
    else:
        client.admin.command("ping")
        print("not refused")
except PyMongoError as e:
    print("refused:", e)
