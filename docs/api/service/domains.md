# Domain ownership

`GET /v1/domains/{name}` requires a service Bearer token with `domain_read`.
Other grants, including `identity_read` and `identity_write`, do not authorize it.

```json
{
  "name": "example.com",
  "directory_id": "00000000-0000-0000-0000-000000000001",
  "verified_at": "2026-12-03T00:00:00Z"
}
```

Names are lowercased and internationalized domains are stored as punycode.
Unknown domains return `404`. Unverified claims return `200` with
`verified_at: null`; they authorize neither sign-in nor mail routing. Responses
use `Cache-Control: no-store` so consumers can recheck ownership.

A domain belongs to one directory, and a directory can own one domain. Operator
code attaches a claim with `Engine::attach_domain(directory_id, name, verified)`;
`verified: true` asserts control and atomically sets the directory's primary
domain. `Engine::assert_domain_verified` verifies an existing claim only for
its current owner. These methods are for trusted operators. There is no service
API to assert control. Customer DNS challenges and domain takeovers are deferred
to the managed-directory phase.

Mail services must require a non-null `verified_at` and a matching `directory_id`
when binding a domain, and recheck periodically. A stored claim alone does not
prove control.

## Identifier resolution (engine)

`Engine::resolve_identifier(input, bare_directory)` returns an internal target
containing `directory_id`, `username` and `identity_id`, or `None` for any
unresolved input. Lowercasing and IDN-to-punycode conversion match domain
attachment. Dots remain significant, and plus tags are never removed. Only
active addresses held by an identity can resolve. Reserved, role and retired
addresses cannot sign in. Domain verification is checked on each call.

Pass the parsed `ServerConfig::bare_identifier_directory` in the standalone
server, or an explicit directory UUID in an embedded deployment. The server
reads `SURGE_BARE_IDENTIFIER_DIRECTORY`; leaving it unset disables bare-name
resolution. No seeded UUID or single-directory fallback is assumed. An invalid
configured UUID fails startup. This policy is consumed by the new identifier
entry points; the legacy username endpoints are replaced in the following flow
and service API tasks.

Every attempt uses one database query, including malformed identifiers, and
waits until at least 20 ms after entry before returning. Slow database work can
exceed this floor; it is not a constant-time guarantee under load. The internal
target deliberately has no serialization implementation. Public identify
handlers must return the same next-step response for resolved and unresolved
inputs, retain rate limits, and use dummy credential verification when there
is no identity. They must not return the target or its presence to the browser.
