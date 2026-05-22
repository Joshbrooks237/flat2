import type { RiskScore, RiskTier, RouteDecision } from "./types.js";

export function tierFromScore(score: number): RiskTier {
  if (score <= 30) return "NORMAL";
  if (score <= 60) return "SUSPICIOUS";
  return "HOSTILE";
}

export function decisionFromTier(tier: RiskTier): RouteDecision {
  if (tier === "NORMAL") return "forward_origin";
  if (tier === "SUSPICIOUS") return "forward_suspicious";
  return "honeypot";
}

export function routeForScore(score: number): {
  tier: RiskTier;
  decision: RouteDecision;
} {
  const tier = tierFromScore(score);
  return { tier, decision: decisionFromTier(tier) };
}

export function suspiciousDelayMs(requestsWindowCount: number, score: number): number {
  const base = ((requestsWindowCount % 6) + 1) * 52;
  const tail = ((score % 5) + 1) * 17;
  return Math.min(base + tail, 420);
}
