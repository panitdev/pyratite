# @panit/pyratite-auth-react

Shared sign-in for the Auth UI and embedded apps, built on `@panit/pyratite-client`
0.4.0 or later. A framework-independent controller owns flow transitions; React parts render
native elements without styles, routing, animation, icons, or translation dependencies.

Install from JSR with `bunx jsr add @panit/pyratite-auth-react`. For npm-compatible
installs, configure `@jsr:registry=https://npm.jsr.io` in `.npmrc` and use
`"@panit/pyratite-auth-react": "npm:@jsr/panit__pyratite-auth-react@^0.3.0"`.
React is a peer dependency (18.3 or 19). The controller is also exported separately
from `@panit/pyratite-auth-react/controller`.

## Inline sign-in

Create one controller per mounted sign-in experience. An Auth UI can pass its
`?flow=` value as `flowId`; otherwise the controller creates an inline flow.
The app's origin needs Pyratite's credential-entry CORS permission and inline flow
init needs `allow_inline`. CORS permission for session reads alone is insufficient.

```tsx
import { useEffect, useState } from "react";
import { PyratiteClient } from "@panit/pyratite-client";
import {
  AuthController, AuthRoot, AuthStage, AuthForm, AuthError,
  IdentifierInput, IdentifierDisplay, PasswordInput, TotpInput,
  PassphraseInput, UsernameInput, MethodButton, RestartButton, useAuth,
} from "@panit/pyratite-auth-react";

function Login({ pyratiteUrl, onComplete }) {
  const [controller] = useState(() => new AuthController({
    client: new PyratiteClient({ baseUrl: pyratiteUrl }),
    mode: "inline",
    // Optional: flowId: new URLSearchParams(location.search).get("flow") ?? undefined,
    // A single-directory deployment can provide its known policy here.
    // Multi-directory hosts must resolve policy for the bound directory.
    capabilities: () => ({ registration: true, passphrase: true }),
  }));
  return <AuthRoot controller={controller}><Steps onComplete={onComplete} /></AuthRoot>;
}

function Steps({ onComplete }) {
  const { result, busy } = useAuth();
  useEffect(() => { if (result) onComplete(result); }, [result, onComplete]);
  return <>
    <AuthError>{error => translateError(error)}</AuthError>
    <AuthStage stage="identifier">
      <AuthForm>
        <label>Username or email <IdentifierInput /></label>
        <button disabled={busy}>Continue</button>
      </AuthForm>
    </AuthStage>
    <AuthStage stage="password">
      <IdentifierDisplay />
      <AuthForm>
        <label>Password <PasswordInput /></label>
        <button disabled={busy}>Sign in</button>
      </AuthForm>
      <MethodButton method="passphrase">Use passphrase</MethodButton>
      <MethodButton method="recover">Reset password</MethodButton>
      <MethodButton method="register">Create account</MethodButton>
    </AuthStage>
    <AuthStage stage="totp">
      <AuthForm>
        <label>Authenticator code <TotpInput /></label>
        <button disabled={busy}>Verify</button>
      </AuthForm>
    </AuthStage>
    <AuthStage stage="passphrase">
      <AuthForm>
        <label>Passphrase <PassphraseInput /></label>
        <button disabled={busy}>Sign in</button>
      </AuthForm>
      <MethodButton method="password">Use password</MethodButton>
    </AuthStage>
    <AuthStage stage="recover">
      <AuthForm>
        <label>Passphrase <PassphraseInput /></label>
        <label>New password <PasswordInput /></label>
        <button disabled={busy}>Reset password</button>
      </AuthForm>
    </AuthStage>
    <AuthStage stage="register">
      <IdentifierDisplay />
      <AuthForm>
        <label>New password <PasswordInput /></label>
        <button disabled={busy}>Create account</button>
      </AuthForm>
    </AuthStage>
    <RestartButton>Change account</RestartButton>
  </>;
}
```

`translateError` and `onComplete` are supplied by the host. Translate
`invalid_credentials` as “Incorrect account or password”; handle `username_taken`
and `signup_not_allowed` separately. English and Korean copy, labels, success
screens, password confirmation, and terms acceptance belong to the host.

Completion does not navigate automatically: use `result.return_to` or update the
app's session in `onComplete`. Effects may run more than once in React development
Strict Mode, so make completion handling idempotent. Keep controller options stable;
create a new controller when changing deployment or return destination.

## Registration

For a dedicated registration page, replace the identifier-stage form above with:

```tsx
<AuthForm registration>
  <label>Username <UsernameInput />
    <RegistrationDomain>{domain => <span>@{domain}</span>}</RegistrationDomain></label>
  <button>Continue</button>
</AuthForm>
```

The domain comes from Pyratite (`GET /v1/registration`): the signup directory's
verified primary domain. `RegistrationDomain` loads it on mount; hosts without the
React parts call `controller.loadRegistration()` and read `registration` from the
state. Pass the `registrationDomain` option only to override it.
Submitting calls `identify("<username>@<domain>")`, or `identify("<username>")`
when the signup directory has no domain, then enters the register stage only when
the host policy allows it. When Pyratite reports signup closed, it fails with
`signup_not_allowed` without identifying. If Pyratite cannot be read, the error is
shown, sign-in keeps working, and the next attempt reads it again. Slugs require 3–32 letters, digits or hyphens;
login identifiers permit shorter managed-directory names according to server policy.
The later registration request sends only password and CSRF token. A
`signup_not_allowed` response returns to password and hides the registration method.
`username_taken` keeps the registration error visible; use Change account to start
again with a different username.

## Directory capabilities and future SSO

The identify response contains only `next` and `identifier_display`. It exposes
neither directory permissions nor an external SSO destination. Until that API is
extended, the host supplies `capabilities(result)` from deployment policy. Both
optional paths default to hidden. Do not infer permissions from account existence,
or enable registration for a managed directory. These flags control UI only;
Pyratite must authorize every submission. An unknown identifier must follow the same
policy and UI path as a known one in the same directory.

`next: "sso_redirect"` is reserved for future directory-specific external OIDC/SAML.
It currently yields a host-translatable `unexpected_response` error and does not
navigate. There is no invented endpoint or destination. This is separate from
Pyratite's existing redirect mode below.

## Pyratite redirect mode

```ts
const controller = new AuthController({
  client: new PyratiteClient({ baseUrl: "https://pyratite.example.com" }),
  mode: "redirect",
  returnTo: "https://app.example.com/after-login",
  loginOptions: { intent: "add_account" }, // optional
});
await controller.start();
```

This navigates through `client.loginUrl(returnTo)` to Pyratite, which redirects to the
Auth UI. It performs no inline credential requests. Navigation can be injected with
`navigate(url)` for a router or tests; the default is `window.location.assign`.

## Controller and recovery behavior

`getSnapshot()` and `subscribe()` work without React. Call `start()`, `identify()`,
then `submitPassword()`; a TOTP response changes the stage to `totp`. Use
`choose("passphrase" | "recover" | "register" | "password")` to switch allowed methods.
Passphrase recovery calls `recoverPassword(passphrase, newPassword)` and completes
with the newly authenticated session.

Expired-flow errors at any stage automatically clear the binding and create a fresh
flow at identifier. `restart()` does the same for account edits. Duplicate submissions
are ignored while busy, and late responses from replaced flows cannot overwrite
current state. Controller state never retains credential input. Native form parts
clear their fields after submission and unmount inactive stages. Custom controlled
inputs used with the controller directly must clear secrets themselves.

A failed restart stays at idle with an error and can be retried with `restart()`.
Auth UIs without inline initialization can supply `createFlow()` to obtain a fresh
flow through their own supported transport. If the host must restart by navigation,
it should handle that instead of calling inline `restart()`. No previous flow's
binding or credential state is restored from browser storage.

The parts expose ordinary HTML props. Hosts can style the native form/fieldset,
supply accessible labels and localized copy, or use `useAuth()` plus
`useAuthController()` with their own components.

## Validation and publication

```sh
bun run typecheck
bun test
bun run build
npx jsr publish --dry-run
```

The release workflow runs these checks and publishes to JSR from a release tag
`@panit/pyratite-auth-react@0.3.0` on `main`. Configure the JSR package's GitHub Actions
publishing connection to `panitdev/pyratite` before the first release.
