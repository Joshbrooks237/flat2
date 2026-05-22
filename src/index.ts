import "dotenv/config";

import Fastify, { type FastifyReply, type FastifyRequest } from "fastify";

import { classifyRequest } from "./classifier.js";
import { createHoneypotPayload } from "./honeypot.js";
import { appendEventLog } from "./logger.js";
import { forwardToOrigin } from "./proxy.js";
import { routeForScore } from "./routing.js";
import { appendRiskOutcome, getSessionForIp, recordIncomingRequest } from "./sessionStore.js";
import type { RequestLogEntry } from "./types.js";

function readEnvOrigin(): string {
  const v = process.env.ORIGIN_URL;
  if (!v?.trim()) {
    console.error("Missing ORIGIN_URL");
    process.exit(1);
  }
  try {
    return new URL(v).toString();
  } catch {
    console.error("ORIGIN_URL is not a valid URL");
    process.exit(1);
  }
}

function clientIp(request: FastifyRequest): string {
  const fwd = request.headers["x-forwarded-for"];
  if (typeof fwd === "string") {
    const first = fwd.split(",")[0];
    if (first?.trim()) return first.trim();
  }
  if (Array.isArray(fwd) && typeof fwd[0] === "string") {
    const first = fwd[0].split(",")[0];
    if (first?.trim()) return first.trim();
  }
  const ip =
    typeof request.socket.remoteAddress === "string"
      ? request.socket.remoteAddress
      : "";
  return ip || "unknown";
}

function flatHeaders(headers: FastifyRequest["headers"]): Record<string, string | string[] | undefined> {
  const out: Record<string, string | string[] | undefined> = {};
  for (const [k, v] of Object.entries(headers))
    out[k.toLowerCase()] = v as string | string[] | undefined;
  return out;
}

async function bootstrap(): Promise<void> {
  const originUrl = readEnvOrigin();

  if (!process.env.OPENAI_API_KEY?.trim()) {
    console.warn(
      "[flat-circle] OPENAI_API_KEY missing — HOSTILE honeypots will resolve to static envelopes only.",
    );
  }

  const port = Number.parseInt(process.env.PORT ?? "8080", 10);
  const logPath = process.env.FC_LOG_PATH ?? "logs/events.jsonl";

  const fastify = Fastify({
    logger: true,
    trustProxy: true,
    bodyLimit: 52_428_800,
    requestTimeout: 120_000,
  });

  fastify.removeAllContentTypeParsers();
  fastify.addContentTypeParser(
    "*",
    { parseAs: "buffer" },
    (_req, body, done) => {
      done(null, Buffer.isBuffer(body) ? body : Buffer.from(String(body ?? "")));
    },
  );

  const handler = async (request: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const ip = clientIp(request);
    const rawPath = request.raw.url ?? "/";

    const pathOnly = rawPath.split("?")[0] ?? rawPath;
    const normalizedPath = pathOnly || "/";

    const session = getSessionForIp(ip);
    recordIncomingRequest(session, normalizedPath);

    const headers = flatHeaders(request.headers);

    const riskScore = classifyRequest(
      {
        pathWithQuery: rawPath,
        method: request.method,
        headers,
      },
      session,
    );

    appendRiskOutcome(session, riskScore);

    const { tier, decision } = routeForScore(riskScore.score);

    const logEntry: RequestLogEntry = {
      ip,
      path: rawPath,
      method: request.method,
      riskScore,
      tier,
      decision,
      timestamp: new Date().toISOString(),
    };

    reply.header("x-flat-circle-decision", decision);

    if (decision === "honeypot") {
      const decoy = await createHoneypotPayload({
        method: request.method,
        pathWithQuery: rawPath,
        headers,
        riskScore,
        session,
      });
      reply.code(200);
      reply.header("x-flat-circle-tier", "HOSTILE");
      reply.header("content-type", decoy.contentType);
      reply.send(decoy.body);
      appendEventLog(logEntry, logPath);
      return;
    }

    if (decision === "forward_suspicious") {
      await forwardToOrigin(originUrl, request, reply, "suspicious", {
        requestsWindowCount: session.requests.length,
        riskScore,
      });
    } else {
      await forwardToOrigin(originUrl, request, reply, "normal", {
        requestsWindowCount: session.requests.length,
        riskScore,
      });
    }

    appendEventLog(logEntry, logPath);
  };

  fastify.all("/", handler);
  fastify.all("/*", handler);

  try {
    await fastify.listen({ port, host: "0.0.0.0" });
    fastify.log.info(`Flat Circle listening :${port} → upstream ${originUrl}`);
  } catch (err) {
    fastify.log.error(err);
    process.exit(1);
  }
}

bootstrap().catch((err) => {
  console.error(err);
  process.exit(1);
});
