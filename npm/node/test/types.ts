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
