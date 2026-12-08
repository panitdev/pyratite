# @panit/surge-client

Browser client for the [Surge](https://docs.surge.panit.dev) authentication API. Covers the browser-facing v1 surface: login flows, session management, second-factor enrollment, and password changes.

Version 0.3 targets the directory-aware Watershed server API and is incompatible with
0.2 servers. Existing deployments should keep `^0.2.0` until their server cutover.

`PyratiteClient` uses browser cookies. `PyratiteServiceClient` is for server-side use
with a service token; never ship service tokens to a browser.

## Install

```bash
bunx jsr add @panit/surge-client@^0.3.0
# or
npx jsr add @panit/surge-client@^0.3.0
```

For npm-compatible consumers, use `npm:@jsr/panit__surge-client@^0.3.0`.

## Migrating from 0.2

- Call `identify(flowId, { identifier, csrf_token })` before submitting credentials
  or registering. Identifiers may be bare usernames or `local@domain` addresses.
- Password, passphrase, registration and recovery use the flow's binding; remove
  `username` from those bodies. Registration takes only `password` and `csrf_token`.
- Sessions include `directory_id`, `directory_kind`, `address`, and `address_id`.
  Use the canonical `address` instead of composing one from the username.
  `address` is null until a directory has a domain; `address_id` remains stable.
- Handle `signup_not_allowed` when the bound directory disallows signup, and
  `username_taken` when a name is already held.
- Service lookup, registration and password authentication use `identifier`.

## Usage

```ts
import { PyratiteClient, PyratiteError } from "@panit/surge-client";

const surge = new PyratiteClient({ baseUrl: "https://auth.example.com" });
```

All requests use `credentials: "include"` so the browser sends and stores the deployment’s session cookie. For cross-origin calls, your frontend's origin must be in the server's `SURGE_SESSION_CORS_ORIGINS`.

### Check authentication state

```ts
const session = await surge.whoami(); // Session | null
if (session) {
  console.log(session.directory_id, session.address, session.address_id);
}
```

### Redirect-mode login (default)

Navigate the browser to the login endpoint; Surge redirects to the auth UI:

```ts
window.location.assign(surge.loginUrl("https://app.example.com/dashboard"));
```

### Inline-mode login (SPAs, requires `allow_inline` on the server)

```ts
const flow = await surge.initLoginFlow("https://app.example.com/dashboard");

const identified = await surge.identify(flow.flow_id, {
  identifier: "alice@example.com",
  csrf_token: flow.csrf_token,
});

if (identified.next === "password") {
  const result = await surge.submitPassword(flow.flow_id, {
    password: "correct-horse-battery-staple",
    csrf_token: flow.csrf_token,
  });
  if ("status" in result) {
    // Prompt for a TOTP code, then call submitTotp with this flow and CSRF token.
  } else if (result.return_to) {
    window.location.assign(result.return_to); // session cookie is already set
  }
}

```

### Auth UI (redirect target)

An auth UI receiving `?flow=aeg_f_...` can load the flow's CSRF token and state:

```ts
const flow = await surge.getFlow(new URLSearchParams(location.search).get("flow")!);
if (flow.state !== "created") {
  // flow already completed or expired — restart login
}
```

### Registration

```ts
const signup = await surge.initLoginFlow();
await surge.identify(signup.flow_id, {
  identifier: "bob@example.com",
  csrf_token: signup.csrf_token,
});
const result = await surge.register(signup.flow_id, {
  password: "correct-horse-battery-staple",
  csrf_token: signup.csrf_token,
});
// Registration logs the user in. Handle signup_not_allowed / username_taken.

```

### OAuth consent

The Surge auth UI receives the flow ID in its `consent_flow` query parameter.
Call `getConsentFlow(flowId)` to load the client, resource, and requested
scopes before prompting the user. Use `client.dynamically_registered` to
indicate when the client's name and logo are untrusted.

After the user decides, submit their selection and follow the OAuth callback.
Omit `scopes` to approve all requested scopes.

```ts
const flow = await surge.getConsentFlow(flowId);
// After the user has made a choice in the consent UI:
const { redirect_to } = await surge.decideConsentFlow(flow.flow_id, {
  approve,
  csrf_token: flow.csrf_token,
});
window.location.assign(redirect_to);
```

The browser must have the session associated with the consent flow.
For cross-origin calls, the UI must run on the configured auth UI origin.

### Logout

```ts
await surge.logout(); // Sign out of the default account.
```

In multi-account mode, `logout()` signs out the client’s pinned account or the browser default. Other accounts stay signed in. An unavailable selection or default returns HTTP 401. Signing out the default leaves the browser without a default until one is selected.

```ts
const work = new PyratiteClient({ baseUrl: surge.baseUrl, accountId: workAccountId });
await work.logout();     // Sign out of this account.
await surge.logoutAll(); // Sign out of all accounts.
```

### Second factors and password changes

```ts
const factors = await surge.getFactors();
const enrollment = await surge.enrollTotp(stepUp);
await surge.confirmTotp(code);
await surge.changePassword(stepUp, "new-correct-horse-battery-staple");
```

`stepUp` is the user's passphrase when one is enrolled, otherwise their
current password. The client also provides `enrollPassphrase`,
`confirmPassphrase`, `removeTotp`, and `removePassphrase`.

After calling `identify` on a fresh login flow, `submitPassphrase` provides standalone passphrase
login and `recoverPassword` provides passphrase-authorized password recovery.

## Server-side service API

Use this client only in backend code. Each request authenticates with a bearer
service token, omits browser cookies, and rejects redirects.

```ts
import { PyratiteServiceClient } from "@panit/surge-client";

const service = new PyratiteServiceClient({
  baseUrl: "https://auth.example.com",
  serviceToken, // read from your server's secret configuration
});
const identity = await service.getIdentity({ identifier: "alice@example.com" });
// Alternatively: getIdentity({ directory_id, username: "alice" }).
const domain = await service.getDomain("example.com"); // requires domain_read
const created = await service.register({
  identifier: "bob@example.com", password, display_name: "Bob",
});
const issued = await service.authenticatePassword({
  identifier: "alice@example.com", password,
});
```

Identity lookup requires `identity_read`; registration and authentication require
`direct_auth`. `issued` contains `{ session, token }`; keep its token on the server.
An unverified domain has `verified_at: null` and must not be treated as verified.

## Error handling

Every non-2xx response throws a `PyratiteError` with the server's stable machine-readable `code` (plus `status`, and `retryAfter` on `rate_limited`):

```ts
try {
  await surge.submitPassword(flowId, body);
} catch (e) {
  if (e instanceof PyratiteError) {
    switch (e.code) {
      case "invalid_credentials": // wrong username or password — show a generic message
      case "rate_limited":        // wait e.retryAfter seconds
      case "invalid_token":       // flow expired or already completed — restart login
    }
    if (e.isRetryable) {
      // rate_limited / unavailable / timeout — safe to retry with backoff
    }
  }
}
```

Exception: `whoami()` returns `null` on 401 instead of throwing, since "not logged in" is an expected state.

## Development

```bash
bun install
bun test          # unit tests (mocked fetch)
bun run build     # emits dist/ (ESM + .d.ts)
```
