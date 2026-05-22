import type { RiskScore, Session } from "./types.js";

const WINDOW_MS = 60_000;
const MAX_REQUESTS = 600;
const MAX_RISK_HISTORY = 200;

function emptySession(): Session {
  return {
    requests: [],
    riskScoreHistory: [],
    rollingAverageRisk: 0,
    trendDelta: 0,
    honeypotCache: {},
  };
}

/** `Map<IP, Session>` — single authoritative session store */
const sessionStore = new Map<string, Session>();

export function getSessionForIp(ip: string): Session {
  let s = sessionStore.get(ip);
  if (!s) {
    s = emptySession();
    sessionStore.set(ip, s);
  }
  return s;
}

/** Sliding window prune + bounded append (call before classify) */
export function recordIncomingRequest(session: Session, normalizedPath: string): void {
  const now = Date.now();
  const cutoff = now - WINDOW_MS;

  session.requests = session.requests.filter((r) => r.t >= cutoff);
  session.requests.push({ t: now, path: normalizedPath });

  if (session.requests.length > MAX_REQUESTS) {
    session.requests = session.requests.slice(-MAX_REQUESTS);
  }
}

/** After score: bounded history + rolling aggregates for session evolution */
export function appendRiskOutcome(session: Session, risk: RiskScore): void {
  const now = Date.now();
  session.riskScoreHistory.push({
    t: now,
    score: risk.score,
    reason: [...risk.reason],
  });

  if (session.riskScoreHistory.length > MAX_RISK_HISTORY) {
    session.riskScoreHistory = session.riskScoreHistory.slice(-MAX_RISK_HISTORY);
  }

  const hist = session.riskScoreHistory;
  const avgAll = hist.reduce((a, h) => a + h.score, 0) / hist.length;
  session.rollingAverageRisk = Math.round(avgAll * 100) / 100;

  if (hist.length <= 1) session.trendDelta = 0;
  else {
    const prevScores = hist.slice(0, -1).map((h) => h.score);
    const prevAvg =
      prevScores.reduce((a, x) => a + x, 0) / Math.max(prevScores.length, 1);
    session.trendDelta =
      Math.round((risk.score - prevAvg) * 100) / 100;
  }
}
