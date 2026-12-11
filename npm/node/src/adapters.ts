// Framework adapters for servers that speak Node's req/res rather than
// Fetch. Neither imports its framework: they rely only on the Node request
// and response objects underneath.

import type { IncomingMessage, ServerResponse } from "node:http";
import type { EmbeddedPyratite } from "./embedded.js";
import type { HttpResponse } from "./native.js";

/** The parts of an Express request the adapter reads, beyond Node's own. */
interface ExpressRequest extends IncomingMessage {
  /** The URL before Express stripped a mount path. */
  originalUrl?: string;
  /** The client address, honoring Express's `trust proxy`. */
  ip?: string;
  /** Set when a body parser ran first and consumed the stream. */
  body?: unknown;
}

type Next = (error?: unknown) => void;

/**
 * Express middleware that answers the browser routes:
 *
 * ```ts
 * app.use("/v1", expressHandler(auth));
 * ```
 *
 * It answers every request it is given, so mount it on `/v1`. It reads the
 * raw body itself; if a body parser such as `express.json()` ran first, it
 * sends the parsed body on as JSON or a form. It also works as a plain
 * `node:http` request listener.
 */
export function expressHandler(
  auth: EmbeddedPyratite,
): (req: IncomingMessage, res: ServerResponse, next?: Next) => void {
  return (req, res, next) => {
    const request = req as ExpressRequest;
    readBody(request)
      .then((body) =>
        auth.handle({
          method: request.method ?? "GET",
          url: request.originalUrl ?? request.url ?? "/",
          headers: headerPairs(request.rawHeaders),
          body,
          remoteAddress: request.ip ?? request.socket.remoteAddress,
        }),
      )
      .then((response) => {
        res.statusCode = response.status;
        for (const [name, values] of groupHeaders(response)) res.setHeader(name, values);
        res.end(request.method === "HEAD" ? undefined : response.body);
      })
      .catch((error: unknown) => {
        if (next) next(error);
        else {
          res.statusCode = 500;
          res.end();
        }
      });
  };
}

/** The parts of Fastify the plugin uses. Real Fastify instances fit it. */
export interface FastifyInstanceLike {
  removeAllContentTypeParsers(): void;
  addContentTypeParser(
    contentType: string,
    options: { parseAs: "buffer" },
    parser: (request: unknown, body: Buffer, done: (error: Error | null, body?: Buffer) => void) => void,
  ): void;
  all(
    path: string,
    handler: (request: FastifyRequestLike, reply: FastifyReplyLike) => Promise<unknown>,
  ): unknown;
}

interface FastifyRequestLike {
  raw: IncomingMessage;
  ip: string;
  body: unknown;
}

interface FastifyReplyLike {
  code(status: number): FastifyReplyLike;
  header(name: string, value: string | string[]): FastifyReplyLike;
  send(body?: Buffer): FastifyReplyLike;
}

/**
 * A Fastify plugin that answers the browser routes (`/v1` and `/v1/*`):
 *
 * ```ts
 * await app.register(fastifyPlugin(auth));
 * ```
 *
 * Register it without a `prefix`: the routes are already under `/v1`. The
 * plugin keeps request bodies raw for its own routes only (Fastify
 * encapsulates it); the app's other routes parse as before.
 */
export function fastifyPlugin(auth: EmbeddedPyratite): (instance: FastifyInstanceLike) => Promise<void> {
  return async (instance) => {
    instance.removeAllContentTypeParsers();
    instance.addContentTypeParser("*", { parseAs: "buffer" }, (_request, body, done) => done(null, body));
    const route = async (request: FastifyRequestLike, reply: FastifyReplyLike) => {
      const response = await auth.handle({
        method: request.raw.method ?? "GET",
        url: request.raw.url ?? "/",
        headers: headerPairs(request.raw.rawHeaders),
        body: Buffer.isBuffer(request.body) ? request.body : undefined,
        remoteAddress: request.ip,
      });
      reply.code(response.status);
      for (const [name, values] of groupHeaders(response)) {
        reply.header(name, values.length === 1 ? values[0]! : values);
      }
      return reply.send(response.body);
    };
    instance.all("/v1", route);
    instance.all("/v1/*", route);
  };
}

/** Node's flat `rawHeaders` list as `[name, value]` pairs, duplicates kept. */
function headerPairs(raw: string[]): string[][] {
  const pairs: string[][] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) pairs.push([raw[i]!, raw[i + 1]!]);
  return pairs;
}

/** Response headers by name, so a repeated one (Set-Cookie) is set once with every value. */
function groupHeaders(response: HttpResponse): Map<string, string[]> {
  const grouped = new Map<string, string[]>();
  for (const [name, value] of response.headers) {
    if (name === undefined || value === undefined) continue;
    const values = grouped.get(name);
    if (values) values.push(value);
    else grouped.set(name, [value]);
  }
  return grouped;
}

/**
 * The request body: read from the stream, or, when a body parser already
 * consumed it, rebuilt from what the parser left on `req.body`.
 */
async function readBody(req: ExpressRequest): Promise<Buffer | undefined> {
  if (req.method === "GET" || req.method === "HEAD") return undefined;
  if (!req.readableEnded) {
    const chunks: Buffer[] = [];
    for await (const chunk of req) chunks.push(typeof chunk === "string" ? Buffer.from(chunk) : chunk);
    return chunks.length ? Buffer.concat(chunks) : undefined;
  }
  const parsed = req.body;
  if (parsed === undefined || parsed === null) return undefined;
  if (Buffer.isBuffer(parsed)) return parsed;
  if (typeof parsed === "string") return Buffer.from(parsed);
  const type = String(req.headers["content-type"] ?? "");
  if (type.includes("application/x-www-form-urlencoded")) {
    return Buffer.from(new URLSearchParams(parsed as Record<string, string>).toString());
  }
  return Buffer.from(JSON.stringify(parsed));
}
