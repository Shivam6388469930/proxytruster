import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Info,
} from "lucide-react";

export interface RiskFactor {
  name: string;
  points: number;
  category?: "network" | "captcha" | "device" | "consistency";
  status: "success" | "warning" | "danger" | "info";
  description?: string;
}

interface RiskFactorsProps {
  factors: RiskFactor[];
}

const CATEGORY_LABELS: Record<NonNullable<RiskFactor["category"]>, string> = {
  network: "Network",
  captcha: "CAPTCHA",
  device: "Device",
  consistency: "Consistency",
};

export default function RiskFactors({ factors }: RiskFactorsProps) {
  const icons = {
    success: ShieldCheck,
    warning: AlertTriangle,
    danger: ShieldAlert,
    info: Info,
  };

  const colors = {
    success: "text-green-400 bg-green-500/10",
    warning: "text-yellow-400 bg-yellow-500/10",
    danger: "text-red-400 bg-red-500/10",
    info: "text-blue-400 bg-blue-500/10",
  };

  return (
    <div className="w-full rounded-2xl border border-slate-700 bg-slate-900 p-6">
      <h2 className="mb-5 text-lg font-semibold text-white">Risk Analysis</h2>

      {factors.length === 0 ? (
        <div className="rounded-xl bg-green-500/10 p-5 text-center">
          <ShieldCheck className="mx-auto mb-2 text-green-400" size={30} />
          <p className="font-medium text-green-400">
            No risk indicators detected
          </p>
          <p className="mt-1 text-sm text-slate-400">
            No issues were identified in the available checks.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {factors.map((factor, index) => {
            const Icon = icons[factor.status];
            const formattedPoints =
              factor.points > 0
                ? `+${factor.points}`
                : factor.points < 0
                ? `${factor.points}`
                : "0";
            const pointsColor =
              factor.points < 0
                ? "text-green-400"
                : factor.points >= 20
                ? "text-red-400"
                : factor.points > 0
                ? "text-yellow-300"
                : "text-slate-400";

            return (
              <div
                key={`${factor.name}-${index}`}
                className="flex items-start justify-between gap-3 rounded-xl border border-slate-800 p-4"
              >
                <div className="flex items-start gap-3">
                  <div className={`rounded-lg p-2 ${colors[factor.status]}`}>
                    <Icon size={19} />
                  </div>

                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="font-medium text-white">{factor.name}</p>
                      {factor.category && (
                        <span className="rounded-md bg-slate-800 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                          {CATEGORY_LABELS[factor.category]}
                        </span>
                      )}
                    </div>

                    {factor.description && (
                      <p className="mt-1 text-sm text-slate-400">
                        {factor.description}
                      </p>
                    )}
                  </div>
                </div>

                <span
                  className={`whitespace-nowrap text-sm font-semibold ${pointsColor}`}
                >
                  {formattedPoints}
                </span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
