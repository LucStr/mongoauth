# Shared code is copied from chauth, not imported

Token verification, the rules format with its loader and lint, the connector's browser login, keychain, token file and service install, and the telemetry setup were copied from [chauth](https://github.com/LucStr/chauth), which has them from [pgauth](https://github.com/LucStr/pgauth), and trimmed. Only pgauth's `pkg/rar`, the `authorization_details` model that issuers also use, is imported.

Each product keeps its own API, releases and reviews. The cost is a third copy: a security fix in token verification, rule evaluation or the connector must be made in all three repositories. The copy is recorded in `NOTICE`.
