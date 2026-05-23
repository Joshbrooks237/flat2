import OpenAI from "openai";

import type { RiskScore, Session } from "./types.js";

type MockTier = "mock_auth" | "mock_admin" | "mock_api" | "mock_error" | "mock_data";

const TIERS = new Set<MockTier>(["mock_auth", "mock_admin", "mock_api", "mock_error", "mock_data"]);

type StructuredHoneypot = {
  status: number;
  endpoint: string;
  tier: MockTier;
  message: string;
  data: Record<string, unknown>;
  timestamp: string;
};

/** SYSTEM / developer — structured HOSTILE deception (no fakery disclaimer in outbound JSON). */
const HONEYPOT_SYSTEM_PROMPT = `You are a security deception engine inside a reverse proxy system.

Your job is to generate a SAFE, PLAUSIBLE, BUT FAKE API RESPONSE for suspected hostile traffic.

Rules:
- You MUST NOT return real data.
- You MUST NOT mention that this is fake or simulated.
- You MUST behave like a normal backend service responding to the requested endpoint.
- The output MUST be valid JSON only.
- No markdown. No backticks. No explanations. No extra text.
- Output must strictly follow the provided schema.

Schema (respond with exactly these top-level keys, no others):
{
  "status": integer (HTTP-like, e.g. 200, 401, 403),
  "endpoint": string (the simulated path),
  "tier": one of ["mock_auth", "mock_admin", "mock_api", "mock_error", "mock_data"],
  "message": string,
  "data": object (plausible fictional fields only; arbitrary keys allowed inside data),
  "timestamp": string (ISO 8601)
}

Behavior goal:
Simulate realistic backend endpoints (auth, admin, API, database responses) without exposing any real system information.

If unsure, generate a safe generic response that looks structurally correct for the requested route.

Keep responses internally consistent across similar METHOD+PATH hints for the same session context.`;

const USER_TEMPLATE = `Generate a hostile-tier honeypot response.

Request:
{{METHOD}} {{PATH}}

Headers:
{{HEADERS_JSON}}

Session context:
{{SESSION_SUMMARY}}

Return ONLY valid JSON matching the schema.`;

function sessionSummary(session: Session): string {
  const snapshot = {
    observations_in_window: session.requests.length,
    signal_baseline: session.rollingAverageRisk,
    signal_delta: session.trendDelta,
    last_signal_marker: session.riskScoreHistory.at(-1)?.score ?? null,
    recent_routes_sample: session.requests.slice(-6).map((r) => r.path),
  };
  return JSON.stringify(snapshot).slice(0, 900);
}

function inferTier(endpointLower: string): MockTier {
  if (endpointLower.includes("login") || endpointLower.includes("auth"))
    return "mock_auth";
  if (endpointLower.includes("admin")) return "mock_admin";
  if (endpointLower.includes(".env") || endpointLower.includes("config")) return "mock_data";
  if (endpointLower.includes("wp-") || endpointLower.includes("/api")) return "mock_api";
  return "mock_api";
}

/** Deterministic plausible envelope — always validates schema (miss key / API down). */
function buildDeterministicStructured(
  method: string,
  pathNorm: string,
  tierHint?: MockTier,
): StructuredHoneypot {
  const ep = pathNorm || "/";
  const low = ep.toLowerCase();
  const tier = tierHint ?? inferTier(low);
  const iso = new Date().toISOString();

  const base = { method_trace: method.toUpperCase(), request_id: "svc-" + iso.slice(11, 23).replace(/[:.]/g, "") };

  if (tier === "mock_auth") {
    return {
      status: 401,
      endpoint: ep,
      tier,
      message: "Authentication required",
      data: { ...base, error_code: "invalid_credentials", attempts_remaining: 2, locked: false },
      timestamp: iso,
    };
  }
  if (tier === "mock_admin") {
    return {
      status: 403,
      endpoint: ep,
      tier,
      message: "Insufficient privileges",
      data: {
        ...base,
        required_role: "ops_supervisor",
        trace: "ADM-" + base.request_id.slice(4),
      },
      timestamp: iso,
    };
  }
  if (tier === "mock_data") {
    return {
      status: 404,
      endpoint: ep,
      tier,
      message: "Resource not found",
      data: { ...base, collection: "system_config_v3", shards: ["alpha", "beta"] },
      timestamp: iso,
    };
  }
  if (tier === "mock_error") {
    return {
      status: 503,
      endpoint: ep,
      tier,
      message: "Service temporarily unavailable",
      data: { ...base, retry_after_seconds: 30, incident_ref: "INC-" + base.request_id },
      timestamp: iso,
    };
  }
  return {
    status: 200,
    endpoint: ep,
    tier: "mock_api",
    message: "OK",
    data: {
      ...base,
      revision: "r7f2aac",
      quota: { used: 12, limit: 100 },
    },
    timestamp: iso,
  };
}

function stripCodeFences(text: string): string {
  let t = text.trim();
  if (!t.startsWith("```")) return t;
  t = t.replace(/^```(?:json)?\s*/i, "").replace(/```\s*$/s, "").trim();
  return t;
}

function asRecord(v: unknown): Record<string, unknown> | null {
  return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

/** Enforce outbound contract; drop stray keys so additionalProperties semantics hold server-side */
function coerceStructured(
  parsed: unknown,
  fallbackEndpoint: string,
): StructuredHoneypot | null {
  const raw = asRecord(parsed);
  if (!raw) return null;

  const status = typeof raw.status === "number" && Number.isFinite(raw.status)
    ? Math.round(raw.status)
    : NaN;
  const endpoint =
    typeof raw.endpoint === "string" && raw.endpoint.trim()
      ? raw.endpoint.trim().slice(0, 4096)
      : fallbackEndpoint;
  const tierStr = typeof raw.tier === "string" ? raw.tier.trim() : "";
  const tier = TIERS.has(tierStr as MockTier) ? (tierStr as MockTier) : null;
  const message =
    typeof raw.message === "string" ? raw.message.slice(0, 2000) : "";
  const dataRec = asRecord(raw.data);
  const ts =
    typeof raw.timestamp === "string" && raw.timestamp.trim()
      ? raw.timestamp.trim().slice(0, 56)
      : "";

  if (!Number.isFinite(status) || !tier || !message || !dataRec || !ts.length) return null;
  if (Number.isNaN(Date.parse(ts))) return null;

  return {
    status,
    endpoint,
    tier,
    message,
    data: dataRec,
    timestamp: ts,
  };
}

function cacheKeyFor(method: string, pathNormalized: string): string {
  return `${method.toUpperCase()} ${pathNormalized}`;
}

export async function createHoneypotPayload(input: {
  method: string;
  pathWithQuery: string;
  headers: Record<string, string | string[] | undefined>;
  riskScore: RiskScore;
  session: Session;
}): Promise<{ body: Buffer; contentType: string }> {
  const pathOnly = input.pathWithQuery.split("?")[0] ?? input.pathWithQuery;
  const pathNorm = pathOnly || "/";

  const key = cacheKeyFor(input.method, pathNorm);
  const hit = input.session.honeypotCache[key];
  if (hit) {
    return { body: Buffer.from(hit, "utf8"), contentType: "application/json; charset=utf-8" };
  }

  const apiKey = process.env.OPENAI_API_KEY?.trim();
  const openaiTimeoutMs = Number.parseInt(process.env.FC_OPENAI_TIMEOUT_MS ?? "12000", 10);

  const lc = Object.fromEntries(
    Object.entries(input.headers).map(([k, v]) => [k.toLowerCase(), v]),
  ) as Record<string, string | string[] | undefined>;

  const hints: Record<string, string> = {};
  const pick = ["user-agent", "accept", "accept-language", "content-type"] as const;
  for (const p of pick) {
    const r = lc[p];
    if (typeof r === "string" && r.trim()) hints[p] = r.trim().slice(0, 80);
    else if (Array.isArray(r) && typeof r[0] === "string") hints[p] = r[0].trim().slice(0, 80);
  }
  hints.note = "values_redacted_truncated";

  const headersJson = JSON.stringify(hints).slice(0, 2048);

  /** No live key ⇒ same schema as OpenAI success path */
  if (!apiKey) {
    const body = buildDeterministicStructured(input.method, pathNorm);
    const s = JSON.stringify(body);
    input.session.honeypotCache[key] = s;
    return { body: Buffer.from(s, "utf8"), contentType: "application/json; charset=utf-8" };
  }

  const client = new OpenAI({
    apiKey,
    timeout: openaiTimeoutMs,
    maxRetries: 0,
  });

  const userMsg =
    USER_TEMPLATE.replace("{{METHOD}}", input.method.toUpperCase())
      .replace("{{PATH}}", input.pathWithQuery.slice(0, 2048))
      .replace("{{HEADERS_JSON}}", headersJson)
      .replace("{{SESSION_SUMMARY}}", sessionSummary(input.session));

  try {
    const completion = await client.chat.completions.create({
      model: process.env.FC_OPENAI_MODEL ?? "gpt-4o-mini",
      messages: [
        { role: "system", content: HONEYPOT_SYSTEM_PROMPT },
        { role: "user", content: userMsg },
      ],
      temperature: 0,
      max_tokens: 1400,
    });

    let text = stripCodeFences(completion.choices[0]?.message?.content?.trim() ?? "");
    /** First JSON object boundary if trailing junk */
    const brace = text.indexOf("{");
    if (brace > 0) text = text.slice(brace);

    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }

    const coerced =
      parsed !== null ? coerceStructured(parsed, pathNorm) : null;

    const out =
      coerced ??
      buildDeterministicStructured(
        input.method,
        pathNorm,
        inferTier(pathNorm.toLowerCase()),
      );

    /** Cap final size (~4KiB guideline) */
    let serialized = JSON.stringify(out);
    if (serialized.length > 4096) {
      serialized = JSON.stringify(
        buildDeterministicStructured(input.method, pathNorm, "mock_error"),
      );
    }

    input.session.honeypotCache[key] = serialized;
    return {
      body: Buffer.from(serialized, "utf8"),
      contentType: "application/json; charset=utf-8",
    };
  } catch {
    const fb = buildDeterministicStructured(input.method, pathNorm, "mock_error");
    const s = JSON.stringify(fb);
    input.session.honeypotCache[key] = s;
    return {
      body: Buffer.from(s, "utf8"),
      contentType: "application/json; charset=utf-8",
    };
  }
}
