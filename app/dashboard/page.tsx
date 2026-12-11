"use client";

import { useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  ShieldCheck,
  LayoutDashboard,
  Activity,
  Globe,
  Fingerprint,
  History,
  Menu,
  ShieldAlert,
  Lock,
  Wifi,
  Server,
  Clock,
  CheckCircle2,
  AlertTriangle,
} from "lucide-react";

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

interface FraudReport {
  id: string;
  persisted?: boolean;
  persistenceWarning?: string;
  score: number;
  riskLevel: RiskLevel;
  decision: FraudDecision;
  confidence: ConfidenceLevel;
  categoryScores: CategoryScores;
  scoreSource: string;
  factors: RiskFactor[];
  generatedAt: string;
  captchaStatus: string;
  captchaDetail?: {
    status: string;
    verified: boolean | null;
    errorCodes: string[];
  };
  ipReputation: {
    fraudScore: number;
    isLocalFallback?: boolean;
    vpn: boolean;
    proxy: boolean;
    tor: boolean;
    activeVpn?: boolean;
    activeTor?: boolean;
    botStatus: boolean;
    isCrawler?: boolean;
    recentAbuse: boolean;
    datacenter?: boolean;
    country?: string;
    connectionType?: string;
    timezone?: string;
    isp?: string;
  };
  environmentChecks?: {
    webdriver: boolean;
    suspiciousUserAgent: boolean;
    timezoneMismatch: boolean;
    platformMismatch: boolean;
    recentScansFromIp: number;
    browserTimezone: string | null;
  };
}

interface HistorySummary {
  id: string;
  score: number;
  riskLevel: RiskLevel;
  decision: FraudDecision;
  captchaStatus: string;
  country: string;
  connectionType: string;
  generatedAt: string;
}

export default function DashboardPage() {
  const [report, setReport] = useState<FraudReport | null>(null);
  const [history, setHistory] = useState<HistorySummary[]>([]);
  const [loadingError, setLoadingError] = useState("");
  const [mobileMenu, setMobileMenu] = useState(false);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileResetKey, setTurnstileResetKey] = useState(0);
  const pageLoadedAtRef = useRef<number>(0);

  useEffect(() => {
    pageLoadedAtRef.current = performance.now();

    fetch("/api/fraud-check?limit=5")
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        if (data?.success && Array.isArray(data.reports)) {
          setHistory(data.reports);
        }
      })
      .catch(() => {
        // Non-blocking history preload
      });
  }, []);

  async function runFraudCheck() {
    setLoadingError("");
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
      let data: { success?: boolean; message?: string; report?: FraudReport };
      try {
        data = JSON.parse(rawText);
      } catch {
        throw new Error(`Server returned an invalid response (HTTP ${response.status})`);
      }

      if (!response.ok || !data.success || !data.report) {
        throw new Error(data.message || "Unable to scan");
      }

      const newReport: FraudReport = data.report;
      setReport(newReport);

      setHistory((prev) => [
        {
          id: newReport.id,
          score: newReport.score,
          riskLevel: newReport.riskLevel,
          decision: newReport.decision,
          captchaStatus: newReport.captchaStatus,
          country: newReport.ipReputation?.country || "Unknown",
          connectionType: newReport.ipReputation?.connectionType || "Unknown",
          generatedAt: newReport.generatedAt,
        },
        ...prev.filter((item) => item.id !== newReport.id).slice(0, 4),
      ]);
    } finally {
      setTurnstileResetKey((prev) => prev + 1);
    }
  }

  const reputation = report?.ipReputation;
  const env = report?.environmentChecks;

  const indicators = [
    {
      title: "VPN Detection",
      value: reputation ? reputation.vpn || reputation.activeVpn : undefined,
      icon: Wifi,
    },
    {
      title: "Proxy Detection",
      value: reputation?.proxy,
      icon: Globe,
    },
    {
      title: "Tor Detection",
      value: reputation ? reputation.tor || reputation.activeTor : undefined,
      icon: ShieldAlert,
    },
    {
      title: "Bot / Crawler IP",
      value: reputation
        ? reputation.botStatus || reputation.isCrawler
        : undefined,
      icon: Fingerprint,
    },
    {
      title: "Recent Abuse",
      value: reputation?.recentAbuse,
      icon: Activity,
    },
    {
      title: "Datacenter IP",
      value: reputation?.datacenter,
      icon: Server,
    },
    {
      title: "Browser Automation",
      value: env ? env.webdriver || env.suspiciousUserAgent : undefined,
      icon: ShieldAlert,
    },
    {
      title: "Timezone Mismatch",
      value: env?.timezoneMismatch,
      icon: Clock,
    },
    {
      title: "Turnstile Challenge",
      value: report
        ? report.captchaDetail?.status === "failed" ||
          report.captchaDetail?.status === "missing"
        : undefined,
      icon: Lock,
    },
  ];

  const captchaSubtitle = !report
    ? "Complete Turnstile before scanning"
    : report.captchaDetail?.status === "verified"
    ? "Turnstile challenge passed (-8 risk credit)"
    : report.captchaDetail?.status === "missing"
    ? "No Turnstile token submitted (+20 risk)"
    : report.captchaDetail?.status === "failed"
    ? "Turnstile verification failed (+25 risk)"
    : "Turnstile server key not configured";

  return (
    <div className="min-h-screen bg-[#080D19] text-white">
      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 border-r border-slate-800 bg-[#0D1424] p-6 ${
          mobileMenu ? "block" : "hidden"
        } lg:block`}
      >
        <div className="flex items-center gap-3">
          <div className="rounded-xl bg-cyan-500/10 p-2">
            <ShieldCheck className="text-cyan-400" size={27} />
          </div>

          <h1 className="text-xl font-bold">
            Survey<span className="text-cyan-400">Trust</span>
          </h1>
        </div>

        <p className="mb-5 mt-10 text-xs font-semibold uppercase tracking-widest text-slate-500">
          Main Menu
        </p>

        <nav className="space-y-2">
          <Link
            href="/dashboard"
            className="flex items-center gap-3 rounded-xl bg-cyan-500/10 px-4 py-3 text-cyan-400"
          >
            <LayoutDashboard size={19} />
            Dashboard
          </Link>

          <button
            onClick={() => {
              setMobileMenu(false);
              runFraudCheck().catch((error) =>
                setLoadingError(
                  error instanceof Error ? error.message : "Scan failed"
                )
              );
            }}
            className="flex w-full items-center gap-3 rounded-xl px-4 py-3 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <Activity size={19} />
            New Scan
          </button>

          <a
            href="#history"
            className="flex items-center gap-3 rounded-xl px-4 py-3 text-slate-400 hover:bg-slate-800"
          >
            <History size={19} />
            Scan History
          </a>

          <a
            href="#security"
            className="flex items-center gap-3 rounded-xl px-4 py-3 text-slate-400 hover:bg-slate-800"
          >
            <Lock size={19} />
            Security Checks
          </a>
        </nav>

        <div className="absolute bottom-6 left-6 right-6">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
            <div className="flex items-center gap-2">
              <ShieldCheck className="text-cyan-400" size={20} />
              <span className="font-semibold">SurveyTrust</span>
            </div>
            <p className="mt-2 text-xs text-slate-500">
              Multi-layer respondent fraud & Turnstile verification.
            </p>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="min-h-screen lg:ml-64">
        <header className="sticky top-0 z-40 flex items-center justify-between border-b border-slate-800 bg-[#080D19]/95 px-5 py-5 backdrop-blur md:px-8">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setMobileMenu(!mobileMenu)}
              className="lg:hidden"
            >
              <Menu size={23} />
            </button>

            <div>
              <h2 className="text-xl font-bold">Dashboard</h2>
              <p className="text-xs text-slate-500">
                Respondent Risk Monitoring
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span className="hidden text-xs text-slate-400 sm:block">
              <span className="mr-2 inline-block h-2 w-2 rounded-full bg-green-400" />
              System available
            </span>

            <div className="flex h-10 w-10 items-center justify-center rounded-full border border-slate-700 bg-slate-800 font-semibold text-cyan-400">
              ST
            </div>
          </div>
        </header>

        <div className="mx-auto max-w-7xl space-y-8 p-5 md:p-8">
          {/* Welcome & Scan Controls */}
          <section className="flex flex-col justify-between gap-5 lg:flex-row lg:items-end">
            <div>
              <h1 className="text-2xl font-bold md:text-3xl">
                Welcome to SurveyTrust
              </h1>
              <p className="mt-2 text-sm text-slate-400">
                Analyze IP reputation, Turnstile human verification, automation
                artifacts, and environment consistency.
              </p>
            </div>

            <div className="w-full space-y-3 lg:w-96">
              <TurnstileWidget
                onTokenChange={setTurnstileToken}
                resetKey={turnstileResetKey}
              />

              <ScanButton
                onScan={async () => {
                  try {
                    await runFraudCheck();
                  } catch (error) {
                    setLoadingError(
                      error instanceof Error ? error.message : "Scan failed"
                    );
                    throw error;
                  }
                }}
              />
            </div>
          </section>

          {loadingError && (
            <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
              {loadingError}
            </div>
          )}

          {report?.persistenceWarning && (
            <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-4 text-sm text-amber-200">
              {report.persistenceWarning}
            </div>
          )}

          {/* Overview Cards */}
          <section className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <div className="rounded-2xl border border-slate-800 bg-[#0D1424] p-5">
              <div className="flex justify-between">
                <span className="text-sm text-slate-400">
                  Fraud Risk Score
                </span>
                <ShieldAlert className="text-cyan-400" />
              </div>

              <h3 className="mt-4 text-3xl font-bold">
                {report ? `${report.score}/100` : "--"}
              </h3>

              <p className="mt-2 text-xs text-slate-500">
                {report
                  ? `${report.riskLevel} risk · Action: ${report.decision}`
                  : "Not scanned yet"}
              </p>
            </div>

            <div className="rounded-2xl border border-slate-800 bg-[#0D1424] p-5">
              <div className="flex justify-between">
                <span className="text-sm text-slate-400">IP Reputation</span>
                <Globe className="text-blue-400" />
              </div>

              <h3 className="mt-4 text-3xl font-bold">
                {reputation
                  ? reputation.isLocalFallback
                    ? "Local"
                    : `${reputation.fraudScore}/100`
                  : "--"}
              </h3>

              <p className="mt-2 text-xs text-slate-500">
                {reputation?.isLocalFallback
                  ? "Private/loopback IP skipped"
                  : reputation?.isp || "IPQS reputation score"}
              </p>
            </div>

            <div className="rounded-2xl border border-slate-800 bg-[#0D1424] p-5">
              <div className="flex justify-between">
                <span className="text-sm text-slate-400">VPN / Proxy / Tor</span>
                <Wifi className="text-purple-400" />
              </div>

              <h3 className="mt-4 text-3xl font-bold">
                {reputation
                  ? reputation.vpn ||
                    reputation.proxy ||
                    reputation.tor ||
                    reputation.activeVpn ||
                    reputation.activeTor
                    ? "Detected"
                    : "None"
                  : "--"}
              </h3>

              <p className="mt-2 text-xs text-slate-500">
                IP connection analysis
              </p>
            </div>

            <div className="rounded-2xl border border-slate-800 bg-[#0D1424] p-5">
              <div className="flex justify-between">
                <span className="text-sm text-slate-400">CAPTCHA Status</span>
                <Lock className="text-yellow-400" />
              </div>

              <h3 className="mt-4 text-3xl font-bold">
                {report ? report.captchaStatus : "--"}
              </h3>

              <p className="mt-2 text-xs text-slate-500">{captchaSubtitle}</p>
            </div>
          </section>

          {/* Risk Score and Factors */}
          {report ? (
            <section className="grid gap-6 lg:grid-cols-2">
              <FraudScore
                score={report.score}
                riskLevel={report.riskLevel}
                decision={report.decision}
                confidence={report.confidence}
                categoryScores={report.categoryScores}
                scoreSource={report.scoreSource}
              />

              <RiskFactors factors={report.factors} />
            </section>
          ) : (
            <section className="rounded-2xl border border-dashed border-slate-700 bg-[#0D1424] px-6 py-14 text-center">
              <div className="mx-auto mb-5 flex h-16 w-16 items-center justify-center rounded-2xl bg-cyan-500/10">
                <ShieldCheck className="text-cyan-400" size={34} />
              </div>

              <h3 className="text-xl font-semibold">No Risk Assessment Yet</h3>

              <p className="mx-auto mt-3 max-w-md text-sm text-slate-400">
                Complete the Turnstile check and run a scan to analyze IP
                reputation, automation artifacts, timezone consistency, and
                weighted risk score.
              </p>
            </section>
          )}

          {/* Security Checks */}
          <section id="security">
            <div className="mb-5">
              <h2 className="text-xl font-bold">Security Analysis</h2>
              <p className="mt-1 text-sm text-slate-500">
                Network, CAPTCHA, and browser integrity checks.
              </p>
            </div>

            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
              {indicators.map((item) => {
                const Icon = item.icon;

                return (
                  <div
                    key={item.title}
                    className="rounded-xl border border-slate-800 bg-[#0D1424] p-5"
                  >
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex items-center gap-3">
                        <Icon className="text-cyan-400" size={21} />
                        <span className="text-sm font-medium">
                          {item.title}
                        </span>
                      </div>

                      {item.value === undefined ? (
                        <span className="text-xs text-slate-500">Pending</span>
                      ) : item.value ? (
                        <span className="flex items-center gap-1 text-xs text-yellow-400">
                          <AlertTriangle size={15} />
                          Flagged
                        </span>
                      ) : (
                        <span className="flex items-center gap-1 text-xs text-green-400">
                          <CheckCircle2 size={15} />
                          Passed
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          {/* Latest Report & History */}
          <section
            id="history"
            className="rounded-2xl border border-slate-800 bg-[#0D1424] p-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-lg font-bold">Latest Scan Report</h2>
                <p className="mt-1 text-sm text-slate-500">
                  Most recent risk assessment and recent scan log.
                </p>
              </div>

              <History className="text-cyan-400" size={22} />
            </div>

            {report ? (
              <div className="mt-6 space-y-4">
                <div className="flex justify-between border-b border-slate-800 pb-4">
                  <span className="text-sm text-slate-400">Report ID</span>
                  <span className="text-xs text-slate-300">{report.id}</span>
                </div>

                <div className="flex justify-between border-b border-slate-800 pb-4">
                  <span className="text-sm text-slate-400">
                    Risk Level & Decision
                  </span>
                  <span className="text-sm font-semibold">
                    {report.riskLevel} ({report.decision})
                  </span>
                </div>

                <div className="flex justify-between border-b border-slate-800 pb-4">
                  <span className="text-sm text-slate-400">Country</span>
                  <span className="text-sm">
                    {reputation?.country || "Unknown"}
                  </span>
                </div>

                <div className="flex justify-between border-b border-slate-800 pb-4">
                  <span className="text-sm text-slate-400">
                    Connection Type
                  </span>
                  <span className="text-sm">
                    {reputation?.connectionType || "Unknown"}
                  </span>
                </div>

                <div className="flex justify-between border-b border-slate-800 pb-4">
                  <span className="text-sm text-slate-400">
                    IP vs Browser Timezone
                  </span>
                  <span className="text-sm">
                    {reputation?.timezone || "N/A"} /{" "}
                    {env?.browserTimezone || "N/A"}
                  </span>
                </div>

                <div className="flex justify-between">
                  <span className="text-sm text-slate-400">Scan Date</span>
                  <span className="text-sm">
                    {new Date(report.generatedAt).toLocaleString()}
                  </span>
                </div>
              </div>
            ) : (
              <p className="mt-6 text-sm text-slate-500">
                Your scan reports will appear here after your first successful
                scan.
              </p>
            )}

            {history.length > 0 && (
              <div className="mt-8 border-t border-slate-800 pt-6">
                <h3 className="mb-3 text-sm font-semibold text-slate-300">
                  Recent Assessments
                </h3>
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs text-slate-300">
                    <thead className="border-b border-slate-800 text-slate-500">
                      <tr>
                        <th className="py-2 pr-4">Score</th>
                        <th className="py-2 pr-4">Risk / Action</th>
                        <th className="py-2 pr-4">CAPTCHA</th>
                        <th className="py-2 pr-4">Country</th>
                        <th className="py-2">Time</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {history.map((item) => (
                        <tr key={item.id}>
                          <td className="py-2.5 pr-4 font-semibold">
                            {item.score}/100
                          </td>
                          <td className="py-2.5 pr-4">
                            {item.riskLevel} ({item.decision})
                          </td>
                          <td className="py-2.5 pr-4">{item.captchaStatus}</td>
                          <td className="py-2.5 pr-4">{item.country}</td>
                          <td className="py-2.5 text-slate-400">
                            {new Date(item.generatedAt).toLocaleString()}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>

          <footer className="border-t border-slate-800 pt-6 text-center text-xs text-slate-500">
            SurveyTrust © {new Date().getFullYear()}. Independent fraud risk
            assessment. Not affiliated with survey providers.
          </footer>
        </div>
      </main>
    </div>
  );
}
