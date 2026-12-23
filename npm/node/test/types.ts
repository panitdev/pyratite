// Compile-only (`npm run typecheck`): the adapters' structural types accept
// the real Express and Fastify, and handler fits the Fetch-style servers.

import { createServer } from "node:http";
import express from "express";
import Fastify from "fastify";
import { embedded, expressHandler, fastifyPlugin } from "../src/index.js";

const auth = await embedded({ dev: true });
express().use("/v1", expressHandler(auth));
createServer(expressHandler(auth));
await Fastify().register(fastifyPlugin(auth));
const fetchHandler: (request: Request) => Promise<Response> = auth.handler;
void fetchHandler;

// The trusted API: EmbeddedPyratite and @pyratite/client's service client
// are both AuthProviders, and the typings generated from the Rust binding
// (src/native.d.ts) agree with @pyratite/client's types both ways, so a
// field added on one side and not the other fails here.

import type * as Client from "@pyratite/client";
import { PyratiteServiceClient } from "@pyratite/client";
import { EmbeddedPyratite } from "../src/index.js";
import type * as Native from "../src/native.js";

const providers: Client.AuthProvider[] = [
  auth,
  new PyratiteServiceClient({ baseUrl: "http://localhost:3000", serviceToken: "token" }),
];
const embeddedIsAProvider: Client.AuthProvider = {} as EmbeddedPyratite;
void providers;
void embeddedIsAProvider;

type Same<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false;
function same<A, B>(check: Same<A, B>): void {
  void check;
}
// @pyratite/client's Session also has `policy?`, sent only by /v1/whoami.
same<Native.Session, Omit<Client.Session, "policy">>(true);
same<Native.Identity, Client.Identity>(true);
same<Native.IssuedSession, Omit<Client.IssuedSession, "session"> & { session: Native.Session }>(true);
same<Native.BrowserSession, Omit<Client.BrowserSession, "session"> & { session: Native.Session }>(true);
same<Native.LinkAuth["created"], Client.LinkAuth["created"]>(true);
same<Native.PendingLogin, Client.PendingLogin>(true);
same<Native.IdentityLink, Client.IdentityLink>(true);
same<Native.LinkSeed, Client.LinkSeed>(true);
same<Native.ProfilePatch, Client.ProfilePatch>(true);
same<Native.RegisterRequest, Client.RegisterRequest>(true);
