# Panit Directories: Surge, Herald & Auth UI Plan

> Local, untracked copy of the Watershed plan, exported 2026-12-02 from the Claude Doc (https://claude.ai/artifact/BddKG5aY8kYRosFThN1a3k), which people edit. Agents read this file. Beads: surge-st4 (Surge), herald-7sj (Herald).

## Project Watershed

## Summary

Surge becomes tenant-aware: every identity belongs to a **directory**, a directory owns verified **domains**, and a username is unique only within its directory. Herald's current users are all Panit employees, so in one offline cutover they become Panit's own managed directory on panit.dev, with their addresses and inboxes unchanged. panit.so opens as a new, empty open directory for the public. Customer workspaces are then further managed directories with their own domains.

The problem today: Surge has a global `username` unique key, Herald derives mail addresses as `username@MAIL_DOMAIN`, and sign-in accepts only a bare username. A workspace needs its own domain (`alice@acme.com`), so sign-in has to accept an email and resolve which directory it belongs to.

**Decision.** Surge owns the identity side of tenancy (directories, domains, identities, sign-in policy, directory roles). A product workspace *is* a Surge directory: Herald and future services keep only their own per-directory data (billing, settings, mail units), keyed by the directory's ID, and never copy its membership, roles or kind. A separate managed-identity service in front of Surge is rejected: it splits the source of truth and leaves the global username key in place.

**Scope.** Four codebases change together:

- `panitdev/surge`: schema, flow API, admin API, session payload, and the `@panit/surge-client` package
- `panitdev/auth`: login and registration UI
- `panitdev/herald`: address provisioning, domain ownership, directory-owned units in place of workspaces, embedded auth dialog
- `panitdev/faber`: embedded auth dialog only

**Constraints.**

- Open-directory users, credentials and Herald inboxes must survive intact.
- Downtime is acceptable, so the cutover runs offline with no dual-running.
- No API backward compatibility: old clients, endpoints and payloads can break at cutover.
- Surge, Herald and Faber are open source and self-hostable. Nothing Panit-specific (panit.so, `panit.dev`, the Auth UI) may be hardcoded; a self-hosted instance must be able to run as a single directory without the Auth UI. Neither the product nor self-hosting is officially released, so no external instance needs an upgrade path.
- Every change lands on a `feat/watershed` branch in each repo, rebased on `main` often and merged together for the cutover. The exception is the two client packages, which publish from `main` first (C1, C2).

## Current state

The stable keys are already right: Surge identities are UUID v7 and Herald and Faber key their users on that UUID. Only Surge's global username, Herald's derived address and the username-only sign-in screens block directories. Read from each repo's default branch on 2026-11-30.

| Area | What exists | Effect on this plan |
| --- | --- | --- |
| Surge `identity` | `id` UUID v7 PK; `username CITEXT UNIQUE` across the whole deployment | The global unique is the one hard blocker |
| Surge `Username` type | 3–32 chars, `[a-z0-9-]`; reserved names hardcoded in the type | Reserved names must become per-directory data |
| Surge `identity_link` | `(provider, subject, verified_at)`, e.g. `('email', 'bob@gmail.com')` | Keep for contact/recovery addresses; not the managed-directory login path |
| Surge credentials, sessions, OAuth | All reference `identity.id` | Untouched by the migration |
| Surge browser sessions | `add_account` intent and an account chooser exist | Switching between an open and a managed account already works |
| Surge registration | Global `SURGE_REGISTRATION`; invite mode returns 500 | Replaced by per-directory signup policy |
| Surge admin | Service tokens with grants (`identity_write`, `direct_auth`, …); no human, directory-scoped admins | Directory roles are new |
| `@panit/surge-client` | Published to JSR at 0.2.x; `submitPassword`/`register` send `username` | Breaking 0.3 release, published first from main |
| Auth UI (`panitdev/auth`) | Two-stage login: username, then password/passphrase/TOTP. Stage 1→2 is client-only, no server call | Needs a server-side identify step between stages |
| Auth UI validation | Username min length 2; Surge requires 3 | Existing bug, fixed in passing |
| Herald `users` | Keyed by `identity_id`; also stores `username` and `address` | Drop both derived columns |
| Herald provisioning | `resolve_user` builds `username@MAIL_DOMAIN`; `MAIL_DOMAIN` defaults to `panit.dev` | Existing addresses are on panit.dev and stay there |
| Herald addresses | `addresses` + `user_addresses` (many-to-many); mailboxes keyed by `address_id` | Address-as-resource already exists; inboxes survive any address rename |
| Herald workspaces | `system` (everyone a member), `personal` (auto per user), `team`; own receivers and senders | Replaced: units are owned by a Surge directory and the workspace tables are dropped (H2, H4) |
| Herald domain ownership | A receiver claims `mail_domain` first-come, first-served; no DNS verification | Security gap: anyone who can register a receiver can claim any domain |
| Herald inbound | Cloudflare worker stages failed deliveries in R2; API replays on startup | No inbound mail is lost during downtime |
| Herald and Faber UIs | Copies of `auth-dialog.tsx` with an `inline` mode that calls `submitPassword` with a username; `redirect` mode sends to Surge login | Inline sign-in breaks with the new flow API |
| Faber API | Keys on identity UUID; username used only in logs | No data change |
| Linear | No issues for Surge or Herald | Nothing to reconcile |

## Target model

A principal is its UUID; a username is an identifier inside one directory; an email address is that username plus a domain the directory has verified. Global email uniqueness follows from each domain belonging to exactly one directory.

Every name at a directory's domain lives in one `surge.address` table: each user's single address, reserved names, role addresses such as `sales@`, and retired names. Surge records who holds a name and its state, never what happens to mail sent to it.

**Entities in Surge**

| Entity | Key fields | Rule |
| --- | --- | --- |
| `directory` | `id`, `kind` (`open` \| `managed`), `primary_domain`, `signup_policy`, `name_policy` | One default directory is seeded by migration with a fixed ID, not a code constant; Panit's deployment turns it into the panit.dev directory |
| `domain` | `name` PK, `directory_id`, `verified_at`, `challenge` | Only verified domains route sign-in or mail |
| `identity` | `id`, `directory_id`, profile, `state` | `Its username is its address row` |
| `address` | `id`, `directory_id`, `local_part`, `identity_id NULL`, `state` (active \| reserved \| retired) | `UNIQUE(directory_id, local_part)` and `UNIQUE(identity_id)`: one address per user. Only a row held by an identity signs in |
| `directory_role` | `identity_id`, `directory_id`, `role` | Human admins of a managed directory |
| `identity_link` | unchanged | Contact and recovery addresses only |

**Name policy.** `directory.name_policy` is a Postgres enum, `surge.name_policy`, that sets which usernames a directory accepts. New directories default to `slug`; the migration seeds the default directory with `slug`, which every existing username already meets.

| Value | Characters | Length | Dots | Use |
| --- | --- | --- | --- | --- |
| `slug` | `a-z`, `0-9`, `-` | 3–32 | Not allowed | Open directories; today's `Username` rule |
| `dotted` | `a-z`, `0-9`, `-`, `.` | 1–64 | Not first or last, never two in a row; significant (`jane.doe` and `janedoe` differ) | Managed directories that keep a company's existing addresses |

**Directory kinds**

- **Open** (panit.so, created empty at cutover): self-service signup, users own their accounts, no customer admins. Panit staff operate it from the internal ops console.
- **Managed** (panit.dev for Panit's employees, then each customer workspace): invite- or admin-only signup, the workspace admins control the account lifecycle and domains.
- Code branches on these attributes, never on a specific directory ID.
- An open account and a managed account are separate principals. The existing account chooser switches between them.

**Sign-in (identifier-first)**

1. The user types an identifier into one field.
2. Surge resolves it: a bare name goes to the directory named by `SURGE_BARE_IDENTIFIER_DIRECTORY` (the panit.so directory in Panit's deployment); `local@domain` goes to the directory that owns the verified domain.
3. Surge binds the flow to `(directory_id, username)` and returns the next step only (`password` today, `sso_redirect` later).
4. The response is identical for known and unknown accounts, so the step cannot enumerate accounts or domains.
5. Credential steps use the bound identity; the client never resends the identifier.

**Session and token claims**: `sub` (identity UUID), `directory_id`, `username`, the canonical `address` (`username@primary_domain`) and its `address_id`. Services never compose an address themselves.

**Authorization split**

- Surge: directory membership, directory roles (manage users, domains, sign-in policy), service grants, an operator role for Panit staff.
- Services: resource permissions (who reads a shared mailbox), always keyed on `sub`.

**Consoles**: one Surge admin API, two frontends. The customer workspace console is scoped to one managed directory. The internal ops console is behind staff SSO, spans all directories, and is the only admin surface for the open directory. Staff access to a managed directory is break-glass: reason required, time-boxed, audited.

## Surge changes

Surge carries most of the work: one migration, a new identify step, a directory-aware session payload, domain verification, and a directory-scoped admin API. Everything that references `identity.id` stays as it is.

**S1. Schema (migration 22)**

- Create `surge.directory`, `surge.domain`, `surge.directory_role`.
- Create `surge.address` (see Target model). Move every `identity.username` into it as an `active` row held by that identity, then drop `identity.username`.
- Create one **default directory** with a fixed, documented UUID: `kind=open`, `signup_policy=self_service` (today's default, `SURGE_REGISTRATION=open`), the current hardcoded reserved names as reserved address rows, and **no domain yet**. The migration is plain SQL and can't read the environment, so nothing carries over from `SURGE_REGISTRATION`. The migration knows nothing about panit.so.
- Add `identity.directory_id`, backfill to the default directory, set `NOT NULL`.
- For Panit, after migrating: `directory update` sets the default directory to `kind=managed`, `signup_policy=admin_only`; attach `panit.dev --verified`; then create a new open directory with `panit.so --verified` and `signup_policy=self_service`. An operator-asserted domain skips the DNS challenge; customer domains never do.
- Until a domain is attached, the directory still accepts bare usernames, so a self-hosted instance that never sets one keeps working as it does today.

**S2. Engine**

- `Username` format rules come from the directory's name_policy, so a managed directory can allow dots. Reserved names are address rows.
- `create_identity` and `get_identity_by_username` take a `directory_id`.
- New `resolve_identifier(input) -> (directory_id, username)`: lowercase, IDN domains to punycode, no plus-stripping. Unknown domain returns a neutral result, never an error that reveals existence. An address row that no identity holds (reserved, role or retired) answers like an unknown name.
- Domain service: issue a TXT challenge (`_surge-verify.<domain>`), check it, set `verified_at`. A domain is unique across all directories. Another directory that passes the challenge takes it over after a grace period, with notice to the old directory's admins, so a lapsed and re-registered domain is not locked out. One domain per directory for now.
- Usernames are never renamed. Reusing a retired name creates a new `address` row with a new ID; the old row, and any mailbox keyed on it, keeps the old ID. The open directory never reuses a name.

**S3. Flow API (breaking)**

| Endpoint | Change |
| --- | --- |
| `POST /v1/flows/{id}/identify` | New. Body `{ identifier, csrf_token }`. Binds the flow to `(directory_id, username)`; returns `{ next: "password" }` (later `"sso_redirect"`) and the display form of the identifier |
| `POST /v1/flows/{id}/password`, `/passphrase` | Drop `username` from the body; use the flow's binding. Reject an unbound flow |
| `POST /v1/flows/{id}/register` | Drop `username`; requires a bound flow whose directory has `signup_policy=self_service` |
| `login_flow` table | Add `directory_id`, `username` columns for the binding |
| Rate limits | Per-identifier keys become `directory_id:username` |

**S4. Session, whoami, userinfo**

- Return `directory_id`, `username`, `address`, `address_id`, plus the directory's `kind`.
- OAuth access tokens and userinfo add `directory_id`, `address_id` and `email` (the canonical address) claims.

**S5. Service API (breaking)**

- `GET /v1/identities?username=` becomes `?identifier=local@domain` (or `directory_id` + `username`).
- `POST /v1/register` and `POST /v1/authenticate/password` take an `identifier`.
- New read-only `domain_read` grant: `GET /v1/domains/{name}` returns the owning directory and `verified_at`.

**S6. Admin API (new)**

- Directory-scoped: list, create, suspend, delete users; reset credentials; revoke sessions; manage domains; create, reserve and retire addresses; manage directory roles.
- Deleting an identity retires its address: the name stays held, not freed.
- Authorized by either a directory role on the caller's session (workspace console) or an operator grant on a service token (ops console and backends).
- Operator access to a managed directory requires a reason and an expiry, and writes an audit entry the directory's admins can see.
- Later: SSO configuration per directory, SCIM, and a consented principal transfer from the open directory into a managed one.

**S7. Config**

- Remove `SURGE_REGISTRATION`. Its value is not migrated: the default directory starts `self_service`, and an operator who wants it closed runs `directory update --signup-policy admin_only`. Surge does not refuse to start if the variable is still set.
- Add `SURGE_BARE_IDENTIFIER_DIRECTORY` (defaults to the default directory's UUID; unset disables bare-name sign-in).
- New CLI: `surge-server directory create | update | list | domain add | domain verify | role grant`, so a self-hosted operator can run everything without an admin UI. `directory update` changes a directory's kind and signup policy.
- Update the deployment docs and changelog. No upgrade guide: self-hosting is not officially supported yet.

**S8. Docs and tests**

- Update `identity-management.md`, `login-flows.md`, `grants.md`, `tokens.md`, CLI reference.
- New tests: identify step (known, unknown, unverified domain all look the same), per-directory uniqueness, reserved names per directory, domain verification, admin API scoping across directories.

## Client, Auth UI and embedded sign-in

Sign-in lives in one shared component, used by the Auth UI and by the inline dialogs in Herald and Faber. Panit's suite redirects to the Auth UI; a self-hosted Herald or Faber with no Auth UI signs in inline. The identify step is written once.

**C1. ****`@panit/surge-client`**** 0.3.0 (breaking)**

Published to JSR from `main` first, before the server work. The 0.3 API is fixed from this plan and tested against mocked responses. Herald, Faber and the Auth UI build against `^0.3.0` on their branches; deployed apps pin `^0.2.0` and never resolve to it. API changes during implementation ship as 0.3.x.

- Add `identify(flowId, { identifier, csrf_token })`.
- Remove `username` from `submitPassword`, `submitPassphrase`, `register`.
- Session types gain `directory_id`, `directory_kind`, `address`, `address_id`.
- Service methods switch to `identifier`.

**C2. Shared sign-in package (new, in the Surge repo)**

Published to JSR from `main` once its state machine settles, like C1. Until then Herald and Faber keep their own dialogs.

- Move the identifier → credential → TOTP stages, registration and passphrase recovery into `@panit/surge-auth-react` next to `surge-client`.
- Headless state machine plus unstyled parts, so the Auth UI, Herald and Faber keep their own look.
- It follows the `next` step Surge returns. When that step is `sso_redirect`, it redirects even in inline mode.
- Herald's and Faber's diverged `auth-dialog.tsx` copies are deleted in favour of it.

**A1. Login page (****`app/auth/login-page.tsx`****)**

- Stage 1: one field labelled "Username or email" (`autoComplete="username"`). Submitting it calls `identify`; stage 2 renders from the returned `next`.
- Stage 2 password, passphrase and TOTP paths stop sending the username.
- `IdentityBadge` shows the display form Surge returns (`alice@panit.so`).
- An expired flow restarts from stage 1, since the binding lives on the flow.

**A2. Registration page (****`app/auth/register-page.tsx`****)**

- Registration is open-directory only. The username field shows a fixed `@panit.so` suffix so people see they are choosing an email address.
- Flow: `identify("<name>@panit.so")`, then `register` with password only.
- `username_taken` stays; new error `signup_not_allowed` for a directory without self-service signup.

**A3. Everywhere else**

- Services page greeting and settings show the full address.
- `en` and `ko` copy: "Username" → "Username or email"; "Incorrect username or password" → "Incorrect account or password".
- Minimum length follows Surge (3), fixing the current mismatch.
- Hide the passphrase and register links when the bound directory does not allow them.

**E1. Herald and Faber**

- Replace `auth-dialog.tsx` with the shared package (C2). Keep both `inline` and `redirect` modes; Panit's deployments set `AUTH_MODE=redirect`, self-hosted defaults stay `inline`.
- Read `address` and `directory_id` from the session instead of the username.
- Bump both to `surge-client` 0.3.0.
- Surge must allow the app's origin in the credential-entry CORS zone only when inline mode is used; document this in the self-hosting guide.

## Herald changes

Herald stops deriving addresses and stops trusting unverified domain claims. Surge decides which directory owns a domain; Herald decides which receiver and mailbox handle it.

**H1. Provisioning (****`crates/api/src/auth.rs`****)**

- `SurgeIdentity` carries `identity_id`, `directory_id`, `address` and `address_id` from the session.
- First login creates the user, records its directory in `directories`, and binds the `address` Surge returned, with its `address_id`, to the receiver its directory has for that domain. No string building.
- A later login whose session `address_id` differs from the stored one is refused.
- Replace `MAIL_DOMAIN` with `SYSTEM_RECEIVER_DOMAIN`, used only to bootstrap the system receiver (H4). Addresses never derive from it.

**H2. Schema (migration)**

- Create `directories` (`id UUID PK`, `created_at`): a registry of the Surge directory IDs Herald has seen, holding only Herald's own per-directory data, never a copy of Surge's. Insert the default directory's documented UUID.
- Add `users.directory_id` and `directory_id UUID NOT NULL` on receivers and senders, all referencing `directories`. Backfill existing users and the system workspace's units with the default directory.
- Delete `personal` and `team` workspaces with their receivers and senders; their addresses are unbound and mail already received stays in its mailboxes. Drop `workspaces` and `workspace_members`.
- Backfill a `user_addresses` row for every `users.address` that lacks one (`ensure_user_address` only ran at login, so dormant users may be missing it).
- Add `addresses.surge_address_id UUID UNIQUE`, filled from `watershed_address_import`, a staging table loaded by hand in cutover step 5. The migration fails if any address has no match, then sets the column `NOT NULL` and drops the staging table; on a database with no addresses it passes with an empty table. Herald's own `BIGINT` address IDs stay, so mailboxes are unchanged.
- Replace `user_addresses` with `users.address_id` (one address per user).
- Drop `users.username` and `users.address`. Display names come from Surge.

**H3. Domain ownership**

- A receiver or sender may bind `mail_domain` only if Surge reports that domain verified for the unit's directory.
- Herald asks Surge (domain_read) when a unit is bound, never on the mail path. Herald keeps its own mail_domain table for mail records only (MX, SPF, DKIM or SES identity, DMARC, check status); it never decides ownership.
- A domain goes active only after Surge reports it verified and its mail records check out. One reconcile job re-checks both every few minutes; a domain Surge no longer reports deactivates its receivers and senders, and mailboxes are kept.
- Personal and team units are deleted at cutover (H2). A custom domain returns only as a verified domain of a managed directory.

**H4. ****Directories replace workspaces**

- A workspace is a Surge directory. Herald owns units (receivers, senders) by `directory_id` and keeps no workspace model of its own: no kinds, no member table, no sync.
- Membership: a user may use their own directory's units. Admin rights come from Surge directory roles (phase 3); until then, operators set up units.
- The system receiver is bootstrapped at every start from `SYSTEM_RECEIVER_DOMAIN` into the directory named by `SYSTEM_DIRECTORY_ID` (default: the default directory's UUID), after Surge confirms the domain is verified for it. In Panit's deployment that stays panit.dev, so the existing receiver, its token and its worker route are untouched. The panit.so receiver is an ordinary receiver of the panit.so directory, created in the window.
- No bring-your-own-domain outside a managed directory.
- Role addresses such as `sales@` are `address` rows no identity holds. Herald delivers a copy to each member's mailbox. Nobody signs in with a role address.
- Offboarding: delete the identity; its address is retired, its mailbox stays, and a forwarding rule on it hands mail to a successor. Forwarding outside the directory needs SRS, and directory admins can turn it off.

**H5. UI (****`packages/ui`****)**

- Remove the inline auth dialog (see E1).
- Settings read the address and directory from the session. The workspace switcher is removed: the Surge account chooser switches between directories.

**H6. Tests**

- Provisioning from a session address; refusing a receiver for an unverified domain; R2 replay of mail staged for a deactivated receiver.

## Migration and cutover

One offline window turns every existing identity into a member of the panit.dev directory and opens an empty panit.so directory. No address changes, so every inbox stays exactly as it is. Rollback is a restore of two database dumps plus the previous images, so nothing in the window is irreversible until traffic resumes.

**Pre-flight (run against production a few days before)**

```sql
-- Surge: existing usernames that dir_panit's reserved list would reject
SELECT username FROM surge.identity WHERE username = ANY(:reserved_names);

-- Herald: users whose stored address has no user_addresses row
SELECT u.id, u.address FROM users u
LEFT JOIN addresses a ON lower(a.address) = lower(u.address)
LEFT JOIN user_addresses ua ON ua.address_id = a.id AND ua.user_id = u.id
WHERE ua.user_id IS NULL;

-- Herald: users holding more than one address (only one survives)
SELECT user_id, count(*) FROM user_addresses GROUP BY 1 HAVING count(*) > 1;

-- Herald: which domains addresses live on today
SELECT split_part(address, '@', 2) AS domain, count(*) FROM addresses GROUP BY 1;

-- Herald: domain claims that will need verification
SELECT id, workspace_id, mail_domain FROM email_receivers WHERE mail_domain IS NOT NULL
UNION ALL
SELECT id, workspace_id, mail_domain FROM email_senders WHERE mail_domain IS NOT NULL;
```

Existing addresses stay on `@panit.dev`; nothing is renamed. The domain query only confirms that no address lives on another domain.

**Rehearsal**

- Restore both production dumps into staging, run the full cutover, run the smoke tests, time it. The real window is that time plus margin.

**Cutover**

1. Announce the window. Freeze deploys.
2. Stop the Surge, Auth UI and Herald API containers. Leave the Cloudflare receiver worker running: inbound mail stages in R2.
3. `pg_dump` Surge and Herald. These are rollback copies only; nothing is loaded from them. Tag the current images as rollback targets.
4. Run Surge migration 22, then the directory CLI steps (S1): `directory update` makes the default directory the managed panit.dev directory, and the open panit.so directory is created. Verify: every identity is in the panit.dev directory; row count unchanged; panit.so has no identities. Revoke every browser session.
5. Copy every panit.dev address out of Surge (address ID and full address) and load it into Herald's `watershed_address_import` staging table with `psql \copy`.
6. Deploy Surge, then the Auth UI, Herald and Faber. Herald's startup migration (H2) fills `addresses.surge_address_id` and refuses to start if any address is unmatched.
7. Create the panit.so receiver in the panit.so directory with its own token, and add the Cloudflare route for panit.so with that token.
8. Herald replays R2 on startup. Watch `raw_inbound_mails.error`.
9. Verify: every Herald address has a `surge_address_id` and the count matches Surge's panit.dev addresses; mailbox and message counts unchanged.
10. Run the smoke tests. Lift the freeze.

**Smoke tests**

- [x] An employee signs in with `username@panit.dev`; a bare username resolves to the panit.so directory, not to them
- [x] Sign in with an account that has TOTP
- [x] Sign in with an unknown identifier and an unknown domain: same response as a known one at the identify step
- [x] Register a new account; it receives `@panit.so`
- [x] Mail sent to the new `@panit.so` address arrives
- [x] A session from before the window is revoked, and that user signs in again cleanly
- [x] An existing inbox shows its full history
- [x] Mail sent during the window arrives after replay
- [x] Outbound send from an existing address
- [x] Faber sign-in redirects to the Auth UI and returns

**Rollback**

- Before step 10 completes: stop everything, restore both dumps, redeploy the tagged images. R2-staged mail replays into the restored Herald.
- After traffic resumes, rollback loses sign-ups and mail received since; prefer a forward fix.

## Phases

Nothing customer-facing ships until the cutover is done: phase 1 builds every breaking change, phase 2 lands them in one window, and only then do workspaces open. The two client packages publish ahead of phase 1, because deployed apps never resolve to them.

**Phase 1: build while the old system runs.** surge-client 0.3 first, from `main`; then Surge S1–S5, S7, S8; Auth UI A1–A3; Herald H1–H6; Faber E1. Rehearse the whole cutover on a restore of production data, and time it. Every open decision is settled; all sessions are revoked at cutover.
Gate: the rehearsal on a production restore passes every smoke test.

**Phase 2: cutover in one offline window.** Migrate Surge and Herald, then deploy all four codebases together. Employees become the panit.dev directory; panit.so opens empty; no inbox moves. Inbound mail stages in R2 during the window and replays on startup.
Gate: production smoke tests pass; forward-fix only from here.

**Phase 3: managed directories, workspaces launch.** Surge S6 admin API; Herald directory admins, role addresses, offboarding; workspace and ops consoles; domain verification flow (TXT challenge) for workspace admins. Customer workspaces join as further managed directories.
Gate: the first managed directory signs in and receives mail on its own domain.

**Phase 4: enterprise follow-ups.** SSO (OIDC, SAML) per directory; SCIM provisioning; consented transfer of an account from the open directory into a workspace; customer-visible access log for staff break-glass.

Phases 1 and 2 are the hard dependency: once they land, a new workspace is a directory row plus a verified domain, and nothing downstream changes again.

## Risks and open decisions

**Risks**

| Risk | Mitigation |
| --- | --- |
| A pre-existing username collides with the per-directory reserved list | Pre-flight query; grandfather or rename those accounts before the window |
| Dormant Herald users lack a `user_addresses` row and lose their inbox link when `users.address` is dropped | Backfill in H2 before the drop; verify the count in cutover step 9 |
| The identify step leaks which accounts or domains exist | Same response shape and timing for known, unknown and unverified; tests in S8 |
| A domain claim made before verification existed keeps routing mail to the wrong workspace | Delete personal and team units at cutover (H2) |
| Some client still uses `surge-client` 0.2 or inline sign-in | Breaks at cutover by design; the product and self-hosting are unreleased, so only Panit's own Auth UI, Herald and Faber are affected |
| Window runs long | Rehearse on a production restore; R2 staging covers inbound mail for any length |
| Rollback after traffic resumes loses new data | Forward-fix policy once smoke tests pass |

**Open decisions**

1. **Existing panit.dev addresses.** Decided: current users are all Panit employees, so they become the managed panit.dev directory with addresses unchanged; panit.so opens empty as the open directory. Nothing is renamed or lost.
2. **Personal bring-your-own-domain.** Decided: dropped. Every custom domain belongs to a managed directory; Herald's `personal` and `team` workspace kinds go with the whole workspace model (H2, H4).
3. **How Herald learns domain ownership.** Decided: Surge owns domain ownership and Herald asks it when binding; Herald keeps mail records in its own mail_domain table; one reconcile job covers both (H3).
4. **Sessions at cutover.** Decided: every browser session is revoked in the window and everyone signs in again (cutover step 4), so no session needs the new claims backfilled.
5. **Panit's own workspace.** Decided with decision 1: panit.dev is the first managed directory, created at cutover rather than in phase 3.
6. **Addresses.** Decided: one address per user, kept in Surge's `address` table together with reserved and retired names. Usernames can't be renamed; reuse means a new row. Role addresses have no holder and can't be used to sign in.
7. **Domains per directory.** Decided: one verified domain per directory for now.
8. **Herald address IDs.** Decided: Herald keeps its own address IDs and stores the Surge address ID beside them. Sessions carry address_id; the window copies the IDs into a staging table that Herald's migration consumes (H2, cutover step 5).
9. **Default signup policy.** Decided: a new deployment starts self_service, as today, and an operator closes it with directory update (S1, S7).
10. **Herald workspaces.** Decided: a workspace is a Surge directory. Herald owns units by directory_id, keeps a directories registry for its own data only, and synchronizes nothing (H2, H4).
