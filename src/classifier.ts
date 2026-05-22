import type { RiskScore, Session } from "./types.js";

const WINDOW_HINT_MS = 60_000;

const SUSPICIOUS_PATHS = ["/admin", "/login", "/wp-login", "/.env"];

function rateContribution(requestsApproxPerMin: number): { points: number; detail?: string } {
  if (requestsApproxPerMin <= 12) return { points: 0 };
  if (requestsApproxPerMin <= 36)
    return {
      points: 12,
      detail: `High request tempo (~${requestsApproxPerMin}/min-equivalent window)`,
    };
  if (requestsApproxPerMin <= 72)
    return {
      points: 28,
      detail: `Very high request tempo (~${requestsApproxPerMin}/min-equivalent window)`,
    };
  return {
    points: 40,
    detail: `Sustained spike (~${requestsApproxPerMin}/min-equivalent window)`,
  };
}

function repeatedPathSignal(hits: Session["requests"]): { points: number; details: string[] } {
  const details: string[] = [];
  const total = hits.length;
  if (total < 4) return { points: 0, details };

  const freq = new Map<string, number>();
  for (const h of hits) freq.set(h.path, (freq.get(h.path) ?? 0) + 1);

  let max = 0;
  for (const c of freq.values()) max = Math.max(max, c);

  const share = max / total;
  let points = 0;

  if (total >= 8 && share >= 0.65) {
    points += 22;
    details.push(`Repeated path dominance (${Math.round(share * 100)}% on one endpoint)`);
  } else if (share >= 0.85 && total >= 4) {
    points += 18;
    details.push(`Extreme fixation on ${max}/${total} requests hitting one path`);
  }

  /** Breadth probing */
  const uniqueRatio = freq.size / total;
  if (total >= 16 && uniqueRatio >= 0.75) {
    points += 12;
    details.push(`Breadth probing (${freq.size} unique paths in brief window)`);
  }

  return { points: Math.min(points, 40), details };
}

function suspiciousLiteralPaths(pathLower: string): { points: number; details: string[] } {
  const details: string[] = [];
  let pts = 0;
  const seen = new Set<string>();

  for (const snip of SUSPICIOUS_PATHS) {
    const low = snip.toLowerCase();
    if (!seen.has(low) && pathLower.includes(low)) {
      seen.add(low);
      details.push(`Sensitive template path contains "${snip}"`);
      pts += 20;
      if (pts >= 60) break;
    }
  }

  return { points: Math.min(pts, 60), details };
}

function headerIssues(headers: Record<string, string | string[] | undefined>): {
  points: number;
  details: string[];
} {
  const details: string[] = [];
  let pts = 0;

  const ua = headers["user-agent"];
  if (!ua || String(ua).trim() === "") {
    pts += 12;
    details.push("Missing User-Agent");
  }

  const al = headers["accept-language"];
  if (!al || String(al).trim() === "") {
    pts += 8;
    details.push("Missing Accept-Language");
  }

  return { points: pts, details };
}

/**
 * Fully deterministic scorer (no RNG, no ML). Expects Session.requests already pruned +
 * current request appended by `sessionStore.recordIncomingRequest`.
 */
export function classifyRequest(
  req: {
    pathWithQuery: string;
    method: string;
    headers: Record<string, string | string[] | undefined>;
  },
  session: Session,
): RiskScore {
  void req.method; /** Reserved for deterministic verb fingerprints */
  void WINDOW_HINT_MS; /** Mirrors sessionStore pruning window (~60s) */

  const pathOnly = req.pathWithQuery.split("?")[0] ?? req.pathWithQuery;
  const normalized = pathOnly || "/";
  const pathLower = normalized.toLowerCase();

  const hits = session.requests;

  /** Window already sliding in sessionStore → count ≈ instantaneous req/min proxy */
  const rpm = hits.length;
  const reason: string[] = [];
  let score = 0;

  const r = rateContribution(rpm);
  score += r.points;
  if (r.detail) reason.push(r.detail);

  const rep = repeatedPathSignal(hits);
  score += rep.points;
  reason.push(...rep.details);

  const lit = suspiciousLiteralPaths(pathLower);
  score += lit.points;
  reason.push(...lit.details);

  const hdr = headerIssues(req.headers);
  score += hdr.points;
  reason.push(...hdr.details);

  score = Math.max(0, Math.min(100, Math.round(score)));

  return {
    score,
    reason: reason.length ? Array.from(new Set(reason)) : ["No elevated signals"],
  };
}
