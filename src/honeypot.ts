import OpenAI from "openai";

import type { RiskScore, Session } from "./types.js";

const BASE_DECOY_PROMPT = `You are generating synthetic SECURITY DECOY DATA for a honeypot system.

All data must be fake. Do not include any real users, systems, or credentials.

Output must resemble a realistic API response.

Return ONLY valid compact JSON suited to METHOD/PATH (≤4KiB serialized, no markdown fences).
Use synthetic identifiers (e.g., NODE_ALPHA, usr_synthetic_91).

METHOD: {{METHOD}}

PATH: {{PATH}}

Analytics hint — do not reuse field names verbatim: {{RISK_HINT}}`;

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

  const safeHint = `score=${input.riskScore.score}; ${input.riskScore.reason.join("; ").slice(0, 520)}`;

  const apiKey = process.env.OPENAI_API_KEY?.trim();
  const openaiTimeoutMs = Number.parseInt(process.env.FC_OPENAI_TIMEOUT_MS ?? "12000", 10);

  if (!apiKey) {
    const offline = JSON.stringify({
      decoy_origin: "static_fallback",
      message: "Synthetic JSON only (missing OPENAI_API_KEY). Origin never queried.",
      users: [{ id: "USR_SYNTH_9902", persona: "analyst_placeholder" }],
    });
    input.session.honeypotCache[key] = offline;
    return { body: Buffer.from(offline, "utf8"), contentType: "application/json; charset=utf-8" };
  }

  const lc = Object.fromEntries(
    Object.entries(input.headers).map(([k, v]) => [k.toLowerCase(), v]),
  ) as Record<string, string | string[] | undefined>;

  const hints: Record<string, string> = {};
  const pick = ["user-agent", "accept", "accept-language", "content-type"] as const;
  for (const p of pick) {
    const r = lc[p];
    if (typeof r === "string" && r.trim()) hints[p] = r.trim().slice(0, 120);
    else if (Array.isArray(r) && typeof r[0] === "string") hints[p] = r[0].trim().slice(0, 120);
  }

  const client = new OpenAI({
    apiKey,
    timeout: openaiTimeoutMs,
    maxRetries: 0,
  });

  const userMsg =
    BASE_DECOY_PROMPT.replace("{{METHOD}}", input.method)
      .replace("{{PATH}}", input.pathWithQuery.slice(0, 2048))
      .replace("{{RISK_HINT}}", safeHint) +
    `\nSANITIZED_HEADER_PREVIEW: ${JSON.stringify(hints)}`;

  try {
    const completion = await client.chat.completions.create({
      model: process.env.FC_OPENAI_MODEL ?? "gpt-4o-mini",
      messages: [
        {
          role: "system",
          content:
            "Produce honeypot JSON strings only — never replay client secrets.",
        },
        { role: "user", content: userMsg },
      ],
      temperature: 0,
      max_tokens: 1400,
    });

    let text = completion.choices[0]?.message?.content?.trim() ?? "{}";
    if (text.startsWith("```")) {
      text = text.replace(/^```(?:json)?\s*/i, "").replace(/```\s*$/s, "").trim();
    }

    JSON.parse(text);
    input.session.honeypotCache[key] = text;
    return { body: Buffer.from(text, "utf8"), contentType: "application/json; charset=utf-8" };
  } catch {
    const fallback = JSON.stringify({
      synthetic_error_code: "HONEYPOT_RENDER_FAILURE",
      message: "Local synthetic outage envelope.",
      remediation: ["Follow internal DECOY_FAILOVER"],
      notice: "No upstream consulted.",
    });
    input.session.honeypotCache[key] = fallback;
    return {
      body: Buffer.from(fallback, "utf8"),
      contentType: "application/json; charset=utf-8",
    };
  }
}
