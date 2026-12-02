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
