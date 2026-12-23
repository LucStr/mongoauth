# The connector gets tokens from a browser login or a file, and never opens a browser for a client

A token source is either `login: browser` (PKCE, refresh token in the OS keychain) or `file`, reread on every connection, with a status file that explains a missing token. connect.yaml cannot name a command to run, which would turn a config file into code execution on every connection.

A client's connection never starts a browser login. MongoDB drivers retry in the background, every few hundred milliseconds and long after the program gave up, and each retry would open another window. The connector logs in once when it starts, the commands a person runs (`mongoauth login`, `mongoauth ls`) do it when needed, and until then clients read "not logged in to <env>; run mongoauth login <env>".

The keychain decides which login a running connector uses. `ls`, `login` and `logout` run in processes of their own and refresh tokens rotate, so a copy in memory is soon the wrong one. Memory counts only while the keychain refuses to save, and a change in the keychain ends that too. There is no lock between processes, so two that save within the same instant can still lose one login; so can stopping the connector while it refreshes. The person then logs in again.

Only the issuer's `invalid_grant` asks for a new login. Any other failure to refresh passes by itself, so it opens no browser and leaves the stored token alone.

The login code and the refresh token go only to https addresses, and only of an issuer whose discovery names itself as configured; redirects are not followed. Any process that reaches a local port, one of another account included, acts as its owner, so listeners must be numeric loopback addresses.
