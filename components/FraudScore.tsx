import { ShieldCheck, ShieldAlert, AlertTriangle } from "lucide-react";
import type {
  CategoryScores,
  ConfidenceLevel,
  FraudDecision,
  RiskLevel,
} from "@/lib/fraud-engine";

interface FraudScoreProps {
  score: number;
  riskLevel: RiskLevel;
  decision?: FraudDecision;
  confidence?: ConfidenceLevel;
  categoryScores?: CategoryScores;
  scoreSource?: string;
}

export default function FraudScore({
  score,
  riskLevel,
  decision,
  confidence,
  categoryScores,
  scoreSource,
}: FraudScoreProps) {
  const config = {
    Low: {
      color: "text-green-400",
      bar: "bg-green-500",
      badge: "border-green-500/30 bg-green-500/10 text-green-400",
      icon: ShieldCheck,
      message: "Your environment looks low-risk and authentic.",
    },
    Medium: {
      color: "text-yellow-400",
      bar: "bg-yellow-500",
      badge: "border-yellow-500/30 bg-yellow-500/10 text-yellow-400",
      icon: AlertTriangle,
      message: "Moderate fraud or verification signals were detected.",
    },
    High: {
      color: "text-red-400",
      bar: "bg-red-500",
      badge: "border-red-500/30 bg-red-500/10 text-red-400",
      icon: ShieldAlert,
      message: "High-risk proxy, automation, or verification failure detected.",
    },
  };

  const current = config[riskLevel];
  const Icon = current.icon;
  const safeScore = Math.max(0, Math.min(100, score));

  const categories = categoryScores
    ? [
        { label: "Network & IP", value: categoryScores.network },
        { label: "CAPTCHA", value: categoryScores.captcha },
        { label: "Device Integrity", value: categoryScores.device },
        { label: "Consistency", value: categoryScores.consistency },
      ]
    : [];

  return (
    <div className="w-full rounded-2xl border border-slate-700 bg-slate-900 p-6">
      <div className="flex items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-semibold text-white">
            Your Fraud Risk Score
          </h2>
          {confidence && (
            <p className="mt-0.5 text-xs text-slate-400">
              Signal Confidence: <span className="text-slate-200">{confidence}</span>
            </p>
          )}
        </div>

        <div className="flex items-center gap-2">
          {decision && (
            <span
              className={`rounded-full border px-3 py-1 text-xs font-semibold ${current.badge}`}
            >
              Action: {decision}
            </span>
          )}
          <Icon className={current.color} size={25} />
        </div>
      </div>

      <div className="my-7 text-center">
        <h1 className={`text-6xl font-bold ${current.color}`}>
          {safeScore}
          <span className="text-2xl text-slate-500">/100</span>
        </h1>

        <p className={`mt-3 text-lg font-semibold ${current.color}`}>
          {riskLevel} Risk
        </p>

        <p className="mt-2 text-sm text-slate-400">{current.message}</p>
      </div>

      <div className="h-3 overflow-hidden rounded-full bg-slate-700">
        <div
          className={`h-full rounded-full transition-all duration-700 ${current.bar}`}
          style={{ width: `${safeScore}%` }}
        />
      </div>

      <div className="mt-3 flex justify-between text-xs text-slate-500">
        <span>0 (Allow)</span>
        <span>30 (Challenge)</span>
        <span>65+ (Block)</span>
      </div>

      {categories.length > 0 && (
        <div className="mt-6 grid grid-cols-2 gap-3 border-t border-slate-800 pt-5">
          {categories.map((cat) => {
            const barColor =
              cat.value >= 65
                ? "bg-red-500"
                : cat.value >= 30
                ? "bg-yellow-500"
                : "bg-cyan-500";
            return (
              <div key={cat.label} className="space-y-1.5">
                <div className="flex justify-between text-xs">
                  <span className="text-slate-400">{cat.label}</span>
                  <span className="font-medium text-slate-200">
                    {cat.value}%
                  </span>
                </div>
                <div className="h-1.5 overflow-hidden rounded-full bg-slate-800">
                  <div
                    className={`h-full rounded-full transition-all duration-500 ${barColor}`}
                    style={{ width: `${cat.value}%` }}
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}

      <p className="mt-5 text-xs text-slate-500">
        {scoreSource
          ? `Engine: ${scoreSource}. Independent risk estimate.`
          : "This is an independent risk estimate, not an official survey provider fraud score."}
      </p>
    </div>
  );
}
