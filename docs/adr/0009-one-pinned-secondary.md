# Reads go to one pinned secondary

A cursor lives on the member that opened it, and drivers read a cursor's batches over any connection of their pool. If each connection went to some secondary, cursors would fail at random. So all `read` connections go to one member, the first healthy secondary by host and port, until it fails; `write:<db>` goes to the primary.

serve resolves the member list and polls each member every 5 s. A secondary is healthy when it answers and its last write is less than 60 s behind the newest member's. This machine's clock is never part of that comparison.

- A member that reports another role loses its connections at once.
- The pin moves after three bad polls in a row, and then the old member's connections are cut, so no pool spans two members. It does not move back.
- A primary that only misses polls keeps its connections until another primary is seen: the network between serve and the primary may be what failed. After three missed polls it gets no new ones.
- serve remembers the highest election it has seen. A primary of an older one, cut off from the others, never gets writes back.
- A new connection checks the role in its own hello and joins the active set under the lock that moves the pin, so none slips past a cut.

A read can still reach a member for a few seconds after it was elected primary. Reads can lag writes; a program that checks its own write reads through the write URI. Without a healthy secondary reads are refused rather than sent to the primary.

mongoauth runs as one replica: two would pin independently and could split one pool, as the old and the new one can for the moments they overlap in a rollout. After a replica set is created anew behind the same address, its elections start over, so restart serve.
