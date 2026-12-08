import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { PyratiteClient } from "@panit/pyratite-client";
import { AuthController, AuthRoot, AuthStage, AuthForm, IdentifierInput, UsernameInput, PasswordInput, MethodButton, IdentifierDisplay, RegistrationDomain } from "../src/index.js";

test("unstyled parts render localized labels and native autocomplete without starting during SSR", () => {
  const controller = new AuthController({ client: new PyratiteClient({ baseUrl: "https://pyratite.example" }) });
  const html = renderToStaticMarkup(<AuthRoot controller={controller}>
    <AuthForm><label>Username or email<IdentifierInput /></label><button>Continue</button></AuthForm>
    <AuthStage stage="password"><PasswordInput /></AuthStage>
    <MethodButton method="register">Register</MethodButton>
  </AuthRoot>);
  expect(html).toContain('autoComplete="username"');
  expect(html).toContain("Username or email");
  expect(html).not.toContain('type="password"');
  expect(html).not.toContain("Register");
  expect(controller.getSnapshot().stage).toBe("idle");
});

test("registration input enforces slug minimum and can show a host-supplied suffix", () => {
  const html = renderToStaticMarkup(<label>사용자 이름<UsernameInput /><span>@example.com</span></label>);
  expect(html).toContain('minLength="3"');
  expect(html).toContain("@example.com");
});

test("bound display is escaped; optional method buttons follow capabilities", async () => {
  const responses = [{ flow_id: "flow", csrf_token: "csrf" }, { next: "password", identifier_display: "<alice>@example.com" }];
  const controller = new AuthController({ client: new PyratiteClient({ baseUrl: "https://pyratite.example", fetch: (async () => Response.json(responses.shift())) as unknown as typeof fetch }),
    capabilities: () => ({ registration: false, passphrase: true }) });
  await controller.start(); await controller.identify("alice");
  const html = renderToStaticMarkup(<AuthRoot controller={controller}>
    <IdentifierDisplay /><MethodButton method="register">Register</MethodButton>
    <MethodButton method="passphrase">Passphrase</MethodButton><MethodButton method="recover">Recover</MethodButton>
  </AuthRoot>);
  expect(html).toContain("&lt;alice&gt;@example.com");
  expect(html).not.toContain("Register");
  expect(html).toContain("Passphrase");
  expect(html).toContain("Recover");
});

test("registration suffix renders Pyratite's domain and nothing without one", async () => {
  for (const [info, expected] of [[{ enabled: true, domain: "panit.so" }, "@panit.so"], [{ enabled: true, domain: null }, ""],
    [{ enabled: false, domain: "panit.so" }, ""]] as const) {
    const controller = new AuthController({ client: new PyratiteClient({ baseUrl: "https://pyratite.example",
      fetch: (async () => Response.json(info)) as unknown as typeof fetch }) });
    await controller.loadRegistration();
    const html = renderToStaticMarkup(<AuthRoot controller={controller}>
      <RegistrationDomain>{(domain) => <span>@{domain}</span>}</RegistrationDomain>
    </AuthRoot>);
    expect(html).toBe(expected ? `<span>${expected}</span>` : "");
  }
});
