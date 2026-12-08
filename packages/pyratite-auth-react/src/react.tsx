import { createContext, useContext, useEffect, useSyncExternalStore } from "react";
import type { ButtonHTMLAttributes, FormHTMLAttributes, InputHTMLAttributes, ReactElement, ReactNode } from "react";
import { AuthController } from "./controller.js";
import type { AuthState, Stage } from "./controller.js";

const Context = createContext<AuthController | null>(null);

/** Keep the controller stable (useState/useMemo). Starting happens after mount, never in SSR. */
export function AuthRoot({ controller, children }: { controller: AuthController; children: ReactNode }): ReactElement {
  useEffect(() => { void controller.start(); }, [controller]);
  return <Context.Provider value={controller}>{children}</Context.Provider>;
}

export function useAuthController(): AuthController {
  const controller = useContext(Context);
  if (!controller) throw new Error("Auth parts must be inside AuthRoot");
  return controller;
}

export function useAuth(): AuthState {
  const controller = useAuthController();
  return useSyncExternalStore(controller.subscribe, controller.getSnapshot, controller.getSnapshot);
}

/** Unmounts inactive stages, including their credential inputs. */
export function AuthStage({ stage, children }: { stage: Stage; children: ReactNode }): ReactNode {
  return useAuth().stage === stage ? children : null;
}

/** Display text comes from Pyratite, not from the identifier the user typed. */
export function IdentifierDisplay(): ReactNode { return useAuth().identifierDisplay; }

/**
 * The registration domain from Pyratite (or the host's registrationDomain override),
 * for the suffix beside UsernameInput. Loads it on mount; renders nothing while
 * loading, when signup is closed, or when the signup directory has no domain.
 */
export function RegistrationDomain({ children }: { children: (domain: string) => ReactNode }): ReactNode {
  const controller = useAuthController();
  const { registration } = useAuth();
  useEffect(() => { void controller.loadRegistration(); }, [controller]);
  return registration?.enabled && registration.domain ? children(registration.domain) : null;
}

/** Hosts translate errors by code, including invalid_credentials and signup_not_allowed. */
export function AuthError({ children }: { children: (error: unknown) => ReactNode }): ReactNode {
  const { error } = useAuth();
  return error ? <div role="alert">{children(error)}</div> : null;
}

/**
 * Unstyled native form. Hosts supply labelled inputs and localized buttons.
 * Credential values live only in the DOM and are cleared after submission.
 * In the identifier stage, registration binds username@<registration domain>.
 */
export function AuthForm({ registration = false, children, ...props }:
  Omit<FormHTMLAttributes<HTMLFormElement>, "onSubmit"> & { registration?: boolean }): ReactElement {
  const auth = useAuth();
  const controller = useAuthController();
  return <form {...props} key={`${auth.flow?.id}:${auth.stage}`} onSubmit={async (event) => {
    event.preventDefault();
    if (auth.busy) return;
    const form = event.currentTarget;
    const data = new FormData(form);
    const value = (name: string): string => String(data.get(name) ?? "");
    try {
      switch (auth.stage) {
        case "identifier":
          if (registration) await controller.identifyRegistration(value("username"));
          else await controller.identify(value("identifier"));
          break;
        case "password": await controller.submitPassword(value("password")); break;
        case "totp": await controller.submitTotp(value("code")); break;
        case "passphrase": await controller.submitPassphrase(value("passphrase")); break;
        case "register": await controller.register(value("password")); break;
        case "recover": await controller.recoverPassword(value("passphrase"), value("new_password")); break;
      }
    } finally { form.reset(); }
  }}>
    <fieldset disabled={auth.busy} aria-busy={auth.busy}>{children}</fieldset>
  </form>;
}

type InputProps = Omit<InputHTMLAttributes<HTMLInputElement>, "name" | "type">;

/** Label with host copy such as "Username or email". Dotted managed names may be one character. */
export function IdentifierInput(props: InputProps): ReactElement {
  return <input autoComplete="username" required {...props} name="identifier" type="text" />;
}
/** Open-directory signup slug; render the host's fixed @domain suffix beside this input. */
export function UsernameInput(props: InputProps): ReactElement {
  return <input autoComplete="username" required minLength={3} maxLength={32} pattern="[a-zA-Z0-9-]{3,32}" {...props} name="username" type="text" />;
}
export function PasswordInput(props: InputProps): ReactElement {
  const { stage } = useAuth();
  const creating = stage === "register" || stage === "recover";
  return <input autoComplete={creating ? "new-password" : "current-password"} required
    minLength={creating ? 8 : undefined} maxLength={creating ? 256 : undefined}
    {...props} name={stage === "recover" ? "new_password" : "password"} type="password" />;
}
export function PassphraseInput(props: InputProps): ReactElement {
  return <input autoComplete="off" required {...props} name="passphrase" type="password" />;
}
export function TotpInput(props: InputProps): ReactElement {
  return <input autoComplete="one-time-code" inputMode="numeric" pattern="[0-9]{6}" maxLength={6} required {...props} name="code" type="text" />;
}

/** Hidden when the bound directory does not allow the requested credential method. */
export function MethodButton({ method, ...props }:
  Omit<ButtonHTMLAttributes<HTMLButtonElement>, "onClick" | "type"> &
  { method: "password" | "register" | "passphrase" | "recover" }): ReactElement | null {
  const auth = useAuth();
  const controller = useAuthController();
  if (!["password", "register", "passphrase", "recover"].includes(auth.stage)) return null;
  if (method === "register" && !auth.capabilities.registration) return null;
  if ((method === "passphrase" || method === "recover") && !auth.capabilities.passphrase) return null;
  return <button {...props} type="button" disabled={auth.busy || props.disabled} onClick={() => controller.choose(method)} />;
}

/** Editing an identifier creates a fresh flow so no previous binding/TOTP challenge survives. */
export function RestartButton(props: Omit<ButtonHTMLAttributes<HTMLButtonElement>, "onClick" | "type">): ReactElement {
  const auth = useAuth();
  const controller = useAuthController();
  return <button {...props} type="button" disabled={auth.busy || props.disabled} onClick={() => void controller.restart()} />;
}
