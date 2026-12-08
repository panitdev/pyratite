import { PyratiteError } from "@panit/pyratite-client";
import type { FlowInit, FlowResult, IdentifyResult, LoginOptions, RegistrationInfo, PyratiteClient } from "@panit/pyratite-client";

/** The browser API used by the controller; injectable for tests and custom transports. */
export type AuthClient = Pick<PyratiteClient,
  "loginUrl" | "initLoginFlow" | "getFlow" | "identify" | "submitPassword" |
  "submitTotp" | "submitPassphrase" | "recoverPassword" | "register" | "getRegistration">;
export type Stage = "idle" | "identifier" | "password" | "totp" | "passphrase" |
  "register" | "recover" | "redirecting" | "complete";
export interface Capabilities {
  /** True only for a self-service open directory. The server enforces this too. */
  registration: boolean;
  passphrase: boolean;
}
export interface ActiveFlow { id: string; csrfToken: string }
export interface AuthState {
  stage: Stage;
  busy: boolean;
  flow: ActiveFlow | null;
  identifierDisplay: string | null;
  capabilities: Readonly<Capabilities>;
  error: unknown;
  result: FlowResult | null;
  /**
   * Self-service registration as Pyratite reports it, or as the host overrides it;
   * null until loadRegistration() runs. A null domain registers a bare name.
   */
  registration: Readonly<RegistrationInfo> | null;
}
export interface AuthOptions {
  client: AuthClient;
  mode?: "inline" | "redirect";
  /** Required in redirect mode. Must be registered with Pyratite. */
  returnTo?: string;
  loginOptions?: LoginOptions;
  /** Existing Auth UI flow from the `flow` query parameter. */
  flowId?: string;
  /**
   * Optional override for the registration domain. Without it the controller
   * reads Pyratite's GET /v1/registration. Never derived from user input.
   */
  registrationDomain?: string;
  /**
   * The identify response does not expose directory capabilities. Hosts supply
   * deployment policy here. Omission hides both optional paths. Do not base this
   * on account existence; known and unknown identifiers must behave identically.
   */
  capabilities?: (identified: IdentifyResult) => Capabilities;
  /** Useful for Auth UIs that must restart via navigation instead of inline init. */
  createFlow?: () => Promise<FlowInit>;
  navigate?: (url: string) => void;
}

const denied: Readonly<Capabilities> = Object.freeze({ registration: false, passphrase: false });
const domainPattern = /^[^\s/@:?#]+(?:\.[^\s/@:?#]+)*$/;

/** Framework-independent controller. Never stores passwords, passphrases or TOTP codes. */
export class AuthController {
  private state: AuthState = Object.freeze({
    stage: "idle", busy: false, flow: null, identifierDisplay: null,
    capabilities: denied, error: null, result: null, registration: null,
  });
  private listeners = new Set<() => void>();
  private generation = 0;
  private initialFlow: string | undefined;
  private registrationLoad: Promise<Readonly<RegistrationInfo> | null> | null = null;

  constructor(private readonly options: AuthOptions) {
    if (options.mode === "redirect" && !options.returnTo) {
      throw new Error("returnTo is required in redirect mode");
    }
    if (options.registrationDomain && !domainPattern.test(options.registrationDomain)) {
      throw new Error("registrationDomain must be a domain name");
    }
    this.initialFlow = options.flowId;
  }

  getSnapshot = (): AuthState => this.state;
  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => { this.listeners.delete(listener); };
  };

  private update(patch: Partial<AuthState>): void {
    this.state = Object.freeze({ ...this.state, ...patch });
    for (const listener of this.listeners) listener();
  }

  private navigate(url: string): void {
    if (this.options.navigate) this.options.navigate(url);
    else window.location.assign(url);
  }

  /** Loads an Auth UI flow, creates an inline flow, or starts Pyratite redirect mode. */
  start = async (): Promise<void> => {
    if (this.state.busy || this.state.stage !== "idle") return;
    await this.load(this.initialFlow);
  };

  /** Discards any binding/result and ignores late responses from the previous flow. */
  restart = async (): Promise<void> => {
    this.initialFlow = undefined;
    await this.load();
  };

  private async load(flowId?: string): Promise<void> {
    const generation = ++this.generation;
    this.update({ stage: "idle", busy: true, flow: null, identifierDisplay: null,
      capabilities: denied, error: null, result: null });
    try {
      if (this.options.mode === "redirect") {
        this.navigate(this.options.client.loginUrl(this.options.returnTo!, this.options.loginOptions));
        this.update({ stage: "redirecting", busy: false });
        return;
      }
      if (flowId) {
        const flow = await this.options.client.getFlow(flowId);
        if (generation !== this.generation) return;
        if (flow.state !== "created") { await this.load(); return; }
        this.update({ stage: "identifier", busy: false,
          flow: Object.freeze({ id: flow.id, csrfToken: flow.csrf_token }),
          error: flow.error ? new PyratiteError(flow.error as PyratiteError["code"], 400) : null });
      } else {
        const flow = await (this.options.createFlow?.() ??
          this.options.client.initLoginFlow(this.options.returnTo, this.options.loginOptions));
        if (generation !== this.generation) return;
        this.update({ stage: "identifier", busy: false,
          flow: Object.freeze({ id: flow.flow_id, csrfToken: flow.csrf_token }) });
      }
    } catch (error) {
      if (generation !== this.generation) return;
      if (flowId && isExpiredFlow(error)) { await this.load(); return; }
      this.update({ busy: false, error });
    }
  }

  private async run(stages: Stage[], action: (flow: ActiveFlow) => Promise<Partial<AuthState>>): Promise<void> {
    if (this.state.busy || !this.state.flow || !stages.includes(this.state.stage)) return;
    const generation = this.generation;
    const flow = this.state.flow;
    this.update({ busy: true, error: null });
    try {
      const patch = await action(flow);
      if (generation === this.generation) this.update({ ...patch, busy: false });
    } catch (error) {
      if (generation !== this.generation) return;
      if (isExpiredFlow(error)) { await this.restart(); return; }
      this.update({ busy: false, error,
        ...(error instanceof PyratiteError && error.code === "signup_not_allowed"
          ? { stage: "password" as const, capabilities: Object.freeze({ ...this.state.capabilities, registration: false }) }
          : {}) });
    }
  }

  identify = async (identifier: string): Promise<void> => this.bind(identifier, false);

  /**
   * Reads whether self-service signup is open and its domain, once per
   * controller. A registration page calls this on mount to show the domain
   * suffix; identifyRegistration calls it when needed. The registrationDomain
   * option, when given, replaces the domain and skips the request. Returns null
   * and sets error when Pyratite cannot be read; sign-in is unaffected.
   */
  loadRegistration = (): Promise<Readonly<RegistrationInfo> | null> => {
    this.registrationLoad ??= this.readRegistration();
    return this.registrationLoad;
  };

  private async readRegistration(): Promise<Readonly<RegistrationInfo> | null> {
    try {
      const info = this.options.registrationDomain
        ? { enabled: true, domain: this.options.registrationDomain }
        : await this.options.client.getRegistration();
      if (info.domain !== null && !domainPattern.test(info.domain)) {
        throw new PyratiteError("unexpected_response", 0, "Pyratite returned an invalid registration domain");
      }
      const registration = Object.freeze({ enabled: info.enabled, domain: info.domain });
      this.update({ registration });
      return registration;
    } catch (error) {
      this.registrationLoad = null;
      this.update({ error });
      return null;
    }
  }

  /**
   * Validates an open-directory slug then binds <name>@<domain>, or the bare
   * name when the signup directory has no domain. Fails with
   * signup_not_allowed, without identifying, when signup is closed.
   */
  identifyRegistration = async (username: string): Promise<void> => {
    if (this.state.busy || !this.state.flow || this.state.stage !== "identifier") return;
    if (!/^[a-z0-9-]{3,32}$/i.test(username)) {
      this.update({ error: new PyratiteError("validation_error", 400, "Choose a username of 3–32 letters, digits or hyphens.") });
      return;
    }
    const registration = await this.loadRegistration();
    if (!registration) return;
    if (!registration.enabled) {
      this.update({ error: new PyratiteError("signup_not_allowed", 403) });
      return;
    }
    const name = username.toLowerCase();
    await this.bind(registration.domain ? `${name}@${registration.domain}` : name, true);
  };

  private async bind(identifier: string, registration: boolean): Promise<void> {
    await this.run(["identifier"], async (flow) => {
      if (!identifier.trim()) throw new PyratiteError("validation_error", 400);
      const result = await this.options.client.identify(flow.id, { identifier: identifier.trim(), csrf_token: flow.csrfToken });
      if (result.next !== "password") {
        // Reserved for external OIDC/SAML; no redirect destination is defined yet.
        throw new PyratiteError("unexpected_response", 0, "Unsupported sign-in step: " + result.next);
      }
      const capabilities = Object.freeze({ ...(this.options.capabilities?.(result) ?? denied) });
      return { identifierDisplay: result.identifier_display, capabilities,
        stage: registration && capabilities.registration ? "register" : "password",
        error: registration && !capabilities.registration ? new PyratiteError("signup_not_allowed", 403) : null };
    });
  }

  /** Changes credential method without discarding the server's binding. */
  choose = (stage: "password" | "passphrase" | "recover" | "register"): void => {
    if (this.state.busy || !["password", "passphrase", "recover", "register"].includes(this.state.stage)) return;
    if ((stage === "passphrase" || stage === "recover") && !this.state.capabilities.passphrase) return;
    if (stage === "register" && !this.state.capabilities.registration) return;
    this.update({ stage, error: null });
  };

  submitPassword = async (password: string): Promise<void> => this.run(["password"], async (flow) => {
    const result = await this.options.client.submitPassword(flow.id, { password, csrf_token: flow.csrfToken });
    return "status" in result && result.status === "totp_required"
      ? { stage: "totp" } : { stage: "complete", result: result as FlowResult };
  });
  submitTotp = async (code: string): Promise<void> => this.run(["totp"], async (flow) => {
    if (!/^\d{6}$/.test(code)) throw new PyratiteError("validation_error", 400);
    return { stage: "complete", result: await this.options.client.submitTotp(flow.id, { code, csrf_token: flow.csrfToken }) };
  });
  submitPassphrase = async (passphrase: string): Promise<void> => this.run(["passphrase"], async (flow) => ({
    stage: "complete", result: await this.options.client.submitPassphrase(flow.id, { passphrase: passphrase.trim(), csrf_token: flow.csrfToken }),
  }));
  register = async (password: string): Promise<void> => this.run(["register"], async (flow) => ({
    stage: "complete", result: await this.options.client.register(flow.id, { password, csrf_token: flow.csrfToken }),
  }));
  recoverPassword = async (passphrase: string, newPassword: string): Promise<void> => this.run(["recover"], async (flow) => ({
    stage: "complete", result: await this.options.client.recoverPassword(flow.id, { passphrase: passphrase.trim(), new_password: newPassword, csrf_token: flow.csrfToken }),
  }));
}

export function isExpiredFlow(error: unknown): boolean {
  return error instanceof PyratiteError && ["invalid_token", "session_expired", "not_found"].includes(error.code);
}
