# The connector gets tokens from a browser login or a file, and never opens a browser for a client

A token source is either `login: browser` (PKCE, refresh token in the OS keychain) or `file`, reread on every connection, with a status file that explains a missing token. connect.yaml cannot name a command to run, which would turn a config file into code execution on every connection.

A client's connection never starts a browser login. MongoDB drivers retry in the background, every few hundred milliseconds and long after the program gave up, and each retry would open another window. The connector logs in once when it starts, the commands a person runs (`mongoauth login`, `mongoauth ls`) do it when needed, and until then clients read "not logged in to <env>; run mongoauth login <env>".

The keychain decides which login a running connector uses. `ls`, `login` and `logout` run in processes of their own and refresh tokens rotate, so a copy in memory is soon the wrong one. Memory counts only when the keychain refused to save.

The login code and the refresh token go only to https addresses, and only of an issuer whose discovery names itself as configured. Any process that reaches a local port acts as its owner, so listeners must be numeric loopback addresses.
