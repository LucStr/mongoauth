# authorization_details rows decide, every token must carry them, and a profile must be covered completely

Rules and tokens use the same RFC 9396 row, `{identifier, actions}`, read by pgauth's `pkg/rar`. serve opens a profile only when the holder's bindings and the token's rows both cover it completely: `read` needs `read` on `*`, `write:<db>` needs `write` on `<db>/*`. A more specific row that takes something away, such as `{orders/secret: []}`, therefore closes the profile, since the upstream user could not leave that collection out. The refusal names the row.

Unlike chauth, a token without the claim is refused instead of reading everything: mongoauth has no older clients to keep working, and a client that forgets to ask should not get the widest read there is. The OAuth scope decides nothing.

Temporary states never look like a denial. While signing keys or rules are not loaded, no healthy member is known or a profile has not passed its check, `/v1/access` and `/v1/connect` answer 503 with the reason, and a 200 list is complete. Clients may treat 400, 401, 403 and 404 as final.
