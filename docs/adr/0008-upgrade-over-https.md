# One HTTPS port; connections are upgraded and then copied

`GET /v1/connect?profile=<profile>` with a Bearer token upgrades an HTTPS connection to MongoDB's wire protocol. The token travels in a header, a refusal is an ordinary HTTP answer, and one port serves everything. Only HTTP/1.1 is offered, because an HTTP/2 stream cannot be taken over. Every other answer ends its connection, and a connection counts as admitted only once it is upgraded, so nobody can hold many without using them.

After the upgrade serve reads one message, the client's `hello`, `isMaster` or `ismaster`, in OP_MSG or OP_QUERY. It sends its own hello upstream with the edited metadata and the client's compression list, logs in, answers the client in its own framing and spelling, and then copies bytes. It drops the flags that would make mongod stream answers or log someone in. Because the compression list is passed on, client and mongod agree on compression that serve never has to read.

mongod refuses metadata over 512 bytes and application names over 128, so serve shortens the client's part, then drops optional fields, before it would lose the user's name.

The connector reads the client's first message before it dials, so that it can answer it: every refusal reaches a driver as `ok: 0` with the reason instead of a closed connection, and a port probe never reaches serve.
