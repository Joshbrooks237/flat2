/** Core risk primitives */
export type RiskScore = {
  score: number;
  reason: string[];
};

/** Tiers mapped from latest score */
export type RiskTier = "NORMAL" | "SUSPICIOUS" | "HOSTILE";

/** Routing outcome for observability — maps 1:1 with tier semantics */
export type RouteDecision = "forward_origin" | "forward_suspicious" | "honeypot";

/** Stateful per-IP session (deterministic bookkeeping; honeypot cache for consistency) */
export type Session = {
  requests: { t: number; path: string }[];
  riskScoreHistory: { t: number; score: number; reason: string[] }[];
  /** Mean of scores in capped `riskScoreHistory` */
  rollingAverageRisk: number;
  /** Latest score − mean of prior history (0 when no prior sample) */
  trendDelta: number;
  honeypotCache: Record<string, string>;
};

export type RequestLogEntry = {
  ip: string;
  path: string;
  method: string;
  riskScore: RiskScore;
  tier: RiskTier;
  decision: RouteDecision;
  timestamp: string;
};
