import { type FastifyReply, type FastifyRequest } from "fastify";

import type { RiskScore } from "./types.js";
import { suspiciousDelayMs } from "./routing.js";

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-connection",
  "transfer-encoding",
  "upgrade",
  "te",
  "trailer",
  "trailers",
  "via",
]);

const RICH_METADATA_HEADERS = new Set(["link", "etag", "alt-svc", "permissions-policy"]);

const TRUNC_SUSPICIOUS = Number.parseInt(process.env.FC_SUSPICIOUS_MAX_BYTES ?? "8192", 10);

export function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function buildUpstreamTarget(originEnv: string, rawUrlFromClient: string): string {
  const origin = new URL(originEnv.endsWith("/") ? originEnv : `${originEnv}/`);

  const incoming = rawUrlFromClient.startsWith("/") ? rawUrlFromClient : `/${rawUrlFromClient}`;

  let basePath = origin.pathname;
  if (basePath.endsWith("/") && basePath !== "/") basePath = basePath.slice(0, -1);

  const combined =
    basePath === "/" ? incoming : `${basePath}${incoming.startsWith("/") ? incoming : `/${incoming}`}`;

  origin.pathname = combined.split("?")[0] ?? combined;
  const qIdx = combined.indexOf("?");
  origin.search = qIdx === -1 ? "" : combined.slice(qIdx);
  return origin.toString();
}

function forwardUpstreamHeaders(originUrlStr: string, request: FastifyRequest): Headers {
  const out = new Headers();
  const dest = new URL(originUrlStr.endsWith("/") ? originUrlStr : `${originUrlStr}/`);

  for (const [name, raw] of Object.entries(request.headers)) {
    const lower = name.toLowerCase();
    if (!raw || lower === "host") continue;
    if (HOP_BY_HOP_HEADERS.has(lower)) continue;

    if (Array.isArray(raw)) {
      for (const v of raw) if (v !== undefined && v !== "") out.append(name, v);
    } else {
      out.set(name, raw);
    }
  }

  out.set("host", dest.host);

  const rid =
    request.headers["x-request-id"] ??
    request.headers["x-correlation-id"] ??
    undefined;
  if (typeof rid === "string") out.set("x-fc-proxy-trace", rid);

  return out;
}

function applyUpstreamHeaders(
  reply: FastifyReply,
  upstream: Response,
  stripAuxHeaders: boolean,
  tierBadge: string,
): void {
  reply.code(upstream.status);

  upstream.headers.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (HOP_BY_HOP_HEADERS.has(lower)) return;
    if (stripAuxHeaders && RICH_METADATA_HEADERS.has(lower)) return;
    if (lower === "content-length") return;
    reply.header(name, value);
  });

  reply.header("x-flat-circle-tier", tierBadge);
}

type ForwardLane = "normal" | "suspicious";

export async function forwardToOrigin(
  originUrl: string,
  request: FastifyRequest,
  reply: FastifyReply,
  lane: ForwardLane,
  ctx: {
    requestsWindowCount: number;
    riskScore: RiskScore;
  },
): Promise<void> {
  if (lane === "suspicious") {
    await sleepMs(suspiciousDelayMs(ctx.requestsWindowCount, ctx.riskScore.score));
    reply.header("x-flat-circle-limited-response", "1");
  }

  const targetUrl = buildUpstreamTarget(originUrl, request.raw.url ?? "/");
  const hdrs = forwardUpstreamHeaders(originUrl, request);

  const method = request.method.toUpperCase();
  const init: RequestInit = {
    method,
    headers: hdrs,
    redirect: "manual",
  };

  const buf =
    Buffer.isBuffer(request.body) ?
      request.body
    : typeof request.body === "string" ?
      Buffer.from(request.body)
    : Buffer.alloc(0);

  if (!(method === "GET" || method === "HEAD")) init.body = buf;

  const upstreamResp = await fetch(targetUrl, init);
  applyUpstreamHeaders(
    reply,
    upstreamResp,
    lane === "suspicious",
    lane === "suspicious" ? "SUSPICIOUS" : "NORMAL",
  );

  if (
    method === "HEAD" ||
    upstreamResp.status === 204 ||
    upstreamResp.status === 304 ||
    !upstreamResp.body
  ) {
    reply.send();
    return;
  }

  let payload = Buffer.from(await upstreamResp.arrayBuffer());

  if (lane === "suspicious" && payload.byteLength > TRUNC_SUSPICIOUS) {
    payload = payload.subarray(0, TRUNC_SUSPICIOUS);
    reply.header("x-flat-circle-response-truncated", String(TRUNC_SUSPICIOUS));
  }

  reply.send(payload);
}
