"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import FraudScore from "@/components/FraudScore";
import RiskFactors, { type RiskFactor } from "@/components/RiskFactors";
import ScanButton from "@/components/ScanButton";
import TurnstileWidget from "@/components/TurnstileWidget";
import { collectClientSignals } from "@/lib/client-signals";
import type {
  CategoryScores,
  ConfidenceLevel,
  FraudDecision,
  RiskLevel,
} from "@/lib/fraud-engine";

interface Report {
  score: number;
  riskLevel: RiskLevel;
  decision?: FraudDecision;
  confidence?: ConfidenceLevel;
  categoryScores?: CategoryScores;
  scoreSource?: string;
  captchaStatus?: string;
  persistenceWarning?: string;
  factors: RiskFactor[];
}

export default function Home() {
  const [report, setReport] = useState<Report | null>(null);
  const [error, setError] = useState("");
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);
  const pageLoadedAtRef = useRef<number>(0);

  useEffect(() => {
    pageLoadedAtRef.current = performance.now();
  }, []);

  async function runFraudCheck() {
    setError("");
    const telemetry = collectClientSignals(pageLoadedAtRef.current);

    try {
      const response = await fetch("/api/fraud-check", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          ...telemetry,
          turnstileToken,
        }),
      });

      const rawText = await response.text();
      let data: { success?: boolean; message?: string; report?: Report };
      try {
        data = JSON.parse(rawText);
      } catch {
        throw new Error(`Server returned an invalid response (HTTP ${response.status})`);
      }

      if (!response.ok || !data.success || !data.report) {
        throw new Error(data.message || "Fraud check failed");
      }

      setReport(data.report);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Fraud check failed");
      throw err;
    } finally {
      // Turnstile tokens are single-use; reset widget after submission.
      setTurnstileResetKey((prev) => prev + 1);
    }
  }

  return (
    <main className="min-h-screen bg-slate-950 px-5 py-16 text-white">
      <div className="mx-auto max-w-3xl">
        <div className="mb-6 flex items-center justify-between">
          <span className="text-xs font-medium uppercase tracking-widest text-cyan-400">
            Respondent Risk Engine
          </span>
          <Link
            href="/dashboard"
            className="text-sm font-medium text-slate-300 transition hover:text-cyan-400"
          >
            Open Dashboard →
          </Link>
        </div>

        <h1 className="mb-3 text-center text-4xl font-bold">
          Survey<span className="text-cyan-400">Trust</span>
        </h1>

        <p className="mb-8 text-center text-slate-400">
          Multi-layer IP intelligence, Turnstile CAPTCHA, automation detection,
          and environment consistency scoring.
        </p>

        <div className="space-y-4">
          <TurnstileWidget
            onTokenChange={setTurnstileToken}
            resetKey={turnstileResetKey}
          />

          <ScanButton onScan={runFraudCheck} />
        </div>

        {error && (
          <div className="mt-5 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
            {error}
          </div>
        )}

        {report && (
          <div className="mt-10 space-y-6">
            {report.persistenceWarning && (
              <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200">
                {report.persistenceWarning}
              </div>
            )}

            <FraudScore
              score={report.score}
              riskLevel={report.riskLevel}
              decision={report.decision}
              confidence={report.confidence}
              categoryScores={report.categoryScores}
              scoreSource={report.scoreSource}
            />

            <RiskFactors factors={report.factors} />
          </div>
        )}
      </div>
    </main>
  );
}
