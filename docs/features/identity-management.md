---
description: User identity model, profile management, account states, and username rules.
---

# Identity Management

Surge maintains a user identity store with profile fields, account state (active/disabled), and username validation rules.

## Watershed schema (migration 22)

On `feat/watershed`, migration `00000000000022_directories` introduces
`surge.directory`, `surge.domain`, `surge.directory_role`, and `surge.address`.
It seeds the default directory with the stable UUID
**`00000000-0000-0000-0000-000000000001`**. Other services use this UUID when
backfilling existing users' directory ownership. It is deployment-neutral:
`kind=open`, `signup_policy=self_service`, `name_policy=slug`, and no domain.
The migration does not read `SURGE_REGISTRATION` or any other environment setting.

Every existing identity keeps its UUID, profile, state, credentials, sessions,
and links. Its new `directory_id` points to the default directory, and its
username moves from `identity.username` to an active address row it holds.
`address.local_part` remains case-insensitive; current names are unique within their directory;
`address.identity_id` is unique, so an identity can hold at most one address.
An address holder and a directory role must belong to the same directory as
the row. The existing 25 reserved names become unheld reserved address rows
in the default directory. A legacy username colliding with one of those names
causes an atomic migration failure; resolve it before cutover.

`surge.name_policy` has `slug` and `dotted` values, with `slug` as the default.
Directory kinds are `open` and `managed`; signup policies are `self_service`,
`invite_only`, and `admin_only`. A domain is owned by exactly one directory,
with at most one domain per directory. `primary_domain`, when set, must refer
to that directory's domain. A null `verified_at` records an unverified domain;
verification and routing checks belong to the domain service.

Retiring an address clears its holder and preserves its row, UUID, and name
reservation. Direct identity deletion is refused while it holds an address;
callers must retire and unbind it first. Migration 23 allows historical retired
rows to coexist with a new current address of the same name. Ordinary identity
creation rejects every existing name, including reserved, unheld role, and
retired addresses. `Engine::reuse_retired_username` is an explicit operation
for managed directories only: it requires retired history, creates a new identity
and address UUID, and preserves every old row. Open directories never reuse names.
Rolling back migration 23 fails atomically if reused names cannot fit the old
uniqueness constraint. The directory admin API is a separate task.

`Engine::create_identity(directory_id, username, display_name)` and
`Engine::get_identity_by_username(directory_id, username)` require a directory UUID.
Identity, credential, and session reads use the held address. Identity creation
validates the current directory policy and inserts the identity and address in
one transaction. Usernames cannot be renamed through profile updates or the CLI.

The default directory needs no domain for bare-name sign-in. Existing facade
and login entry points currently resolve the sole directory from the database;
they refuse ambiguous multi-directory deployments. The identifier-flow task
will replace that interim resolution with a bound directory. No seeded directory
UUID is embedded in the engine.

`down.sql` restores every held address to `identity.username` and removes the
new tables and enum. Rollback fails atomically if an identity has no held
address or if usernames in different directories collide globally. It never
renames or discards identities to force a rollback.

To exercise the migration on isolated scratch databases:

```sh
DATABASE_URL=postgres://localhost/postgres \
  cargo test -p surge-engine --test directories_migration -- --ignored
```

## Identity model

Each user in Surge is represented by an identity record:

| Field | Type | Description |
|---|---|---|
| `id` | `IdentityId` (UUID v7) | Time-sortable unique identifier |
| `directory_id` | UUID | Directory that owns this identity |
| `username` | `Username` | Local part of its held address; unique within its directory |
| `display_name` | `String` | Human-readable name (optional) |
| `avatar_url` | `String` | URL to avatar image (optional) |
| `state` | `IdentityState` | `Active` or `Disabled` |

Identities use **UUID v7**, which embeds a timestamp in the UUID. This gives you time-sortable IDs that are also globally unique — useful for pagination and ordering without a separate `created_at` column.

## Username rules

`Username::new()` folds ASCII uppercase to lowercase and parses the broad
`dotted` syntax. It does not check reservations or select a directory policy.
Use `NamePolicy::validate()` (or `Username::with_policy()`) for a known policy;
the engine always validates against the directory's stored policy when creating
an identity. Existing held names remain readable after policy changes.

| Policy | Length | Characters and format |
|---|---|---|
| `slug` (default) | 3–32 | `a-z`, `0-9`, `-`; no leading, trailing, or consecutive hyphens; preserves existing username syntax |
| `dotted` | 1–64 | `a-z`, `0-9`, `-`, `.`; no leading, trailing, or consecutive dots |

Dots are significant: `jane.doe` and `janedoe` are distinct. Reserved names
come from address rows in each directory; there is no hardcoded reserved list
in the username parser. A name reserved in one directory can be available in
another.

Run the engine policy, reservation, uniqueness, atomicity, and reuse tests with:

```sh
DATABASE_URL=postgres://localhost/postgres \
  cargo test -p surge-engine --test directory_usernames -- --ignored
```

## Creating identities

Identities are created through the registration flow (see [Login Flows](/features/login-flows)) or by a service with the `direct_auth` grant:

```bash
# Service-initiated identity creation
curl -X POST http://localhost:3000/v1/register \
  -H "Authorization: Bearer aeg_svc_..." \
  -H "Content-Type: application/json" \
  -d '{"username": "bob", "password": "correct-horse-battery-staple"}'
```

Registration flows handle CSRF protection and rate limiting automatically; the direct API path does not, so it should only be exposed to trusted internal services.

## Looking up identities

### By ID

```bash
curl http://localhost:3000/v1/identities/018f9a1b-... \
  -H "Authorization: Bearer aeg_svc_..."
```

Requires `identity_read` grant. Returns the full identity record including state.

### By username

```bash
curl "http://localhost:3000/v1/identities?username=alice" \
  -H "Authorization: Bearer aeg_svc_..."
```

Also requires `identity_read`. Returns the matching identity or a not-found error.

## Profile updates

The display name and avatar URL can be updated with a PATCH request. Requires `identity_write` grant:

```bash
curl -X PATCH http://localhost:3000/v1/identities/018f9a1b-.../profile \
  -H "Authorization: Bearer aeg_svc_..." \
  -H "Content-Type: application/json" \
  -d '{"display_name": "Alice J.", "avatar_url": "https://cdn.example.com/alice.png"}'
```

Only the fields you include are updated — omit a field to leave it unchanged. The username cannot be changed via this endpoint.

## Account states

Identities have two states:

| State | Meaning |
|---|---|
| `Active` | Normal state — can authenticate, holds valid sessions |
| `Disabled` | Cannot authenticate; existing sessions are rejected at verification |

Disabling and re-enabling accounts is **CLI-only** — there is no HTTP endpoint for it, on either the browser or service API.

### Disabling an account

```bash
cargo run -p surge-server -- identity disable alice
```

This transitions the identity to `Disabled` state and immediately revokes all of its existing sessions.

### Re-enabling an account

```bash
cargo run -p surge-server -- identity enable alice
```

Returns the identity to `Active`. Sessions issued before the disable are gone (they were revoked); the user needs to log in again.

## Deletion policy

Surge does not support hard deletion of identities. Instead, disable the account via the CLI — this is a **soft-disable** that preserves the identity record and its relationships (audit log entries, past sessions, etc.) while preventing the account from being used. A disabled identity can always be re-enabled.

**Related:** [Password Authentication](/features/password-authentication), [Login Flows](/features/login-flows)
