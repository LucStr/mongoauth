# Nothing deployment-specific in code

mongoauth trusts any OIDC issuer: issuer, audience, claim names, the group prefix, the client allowlist and the access-help text are configuration, and access comes from the rules files ([0002](0002-authorization-as-code.md)). No organisation, identity provider, host name or person appears in code, tests or examples; examples use `example.com`. It works against a managed service and a self-hosted replica set alike.
