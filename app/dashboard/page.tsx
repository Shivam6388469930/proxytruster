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
  X,
  Home,
  ShieldAlert,
  Lock,
  Wifi,
  Server,
  Clock,
  CheckCircle2,
  AlertTriangle,
  LoaderCircle,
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

type ActiveSection = "overview" | "security" | "history";

export default function DashboardPage() {
  const [report, setReport] = useState<FraudReport | null>(null);
  const [history, setHistory] = useState<HistorySummary[]>([]);
  const [loadingError, setLoadingError] = useState("");
  const [isScanning, setIsScanning] = useState(false);
  const [mobileMenu, setMobileMenu] = useState(false);
  const [activeSection, setActiveSection] = useState<ActiveSection>("overview");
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
    if (isScanning) return;

    setLoadingError("");
    setIsScanning(true);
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
        throw new Error(
          `Server returned an invalid response (HTTP ${response.status})`
        );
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
    } catch (error) {
      setLoadingError(error instanceof Error ? error.message : "Scan failed");
      throw error;
    } finally {
      setIsScanning(false);
      setTurnstileResetKey((prev) => prev + 1);
    }
  }

  const reputation = report?.ipReputation;
  const env = report?.environmentChecks;

  type IndicatorState = "pending" | "passed" | "flagged" | "neutral";

  const indicators: Array<{
    title: string;
    state: IndicatorState;
    label?: string;
    icon: typeof Wifi;
  }> = [
    {
      title: "VPN Detection",
      state: !reputation
        ? "pending"
        : reputation.vpn || reputation.activeVpn
        ? "flagged"
        : "passed",
      icon: Wifi,
    },
    {
      title: "Proxy Detection",
      state: !reputation ? "pending" : reputation.proxy ? "flagged" : "passed",
      icon: Globe,
    },
    {
      title: "Tor Detection",
      state: !reputation
        ? "pending"
        : reputation.tor || reputation.activeTor
        ? "flagged"
        : "passed",
      icon: ShieldAlert,
    },
    {
      title: "Bot / Crawler IP",
      state: !reputation
        ? "pending"
        : reputation.botStatus || reputation.isCrawler
        ? "flagged"
        : "passed",
      icon: Fingerprint,
    },
    {
      title: "Recent Abuse",
      state: !reputation
        ? "pending"
        : reputation.recentAbuse
        ? "flagged"
        : "passed",
      icon: Activity,
    },
    {
      title: "Datacenter IP",
      state: !reputation
        ? "pending"
        : reputation.datacenter
        ? "flagged"
        : "passed",
      icon: Server,
    },
    {
      title: "Browser Automation",
      state: !env
        ? "pending"
        : env.webdriver || env.suspiciousUserAgent
        ? "flagged"
        : "passed",
      icon: ShieldAlert,
    },
    {
      title: "Timezone Mismatch",
      state: !env ? "pending" : env.timezoneMismatch ? "flagged" : "passed",
      icon: Clock,
    },
    {
      title: "Turnstile Challenge",
      state: !report
        ? "pending"
        : report.captchaDetail?.status === "verified"
        ? "passed"
        : report.captchaDetail?.status === "not_configured"
        ? "neutral"
        : "flagged",
      label:
        report?.captchaDetail?.status === "verified"
          ? "Verified"
          : report?.captchaDetail?.status === "not_configured"
          ? "Not configured"
          : report?.captchaDetail?.status === "missing"
          ? "Missing"
          : report?.captchaDetail?.status === "failed"
          ? "Failed"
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

  function navItemClass(section: ActiveSection) {
    return activeSection === section
      ? "flex items-center gap-3 rounded-xl bg-cyan-500/10 px-4 py-3 font-medium text-cyan-400 transition"
      : "flex items-center gap-3 rounded-xl px-4 py-3 text-slate-400 transition hover:bg-slate-800 hover:text-white";
  }

  return (
    <div className="min-h-screen bg-[#080D19] text-white">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenu && (
        <div
          aria-hidden="true"
          onClick={() => setMobileMenu(false)}
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-sm lg:hidden"
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 flex w-64 flex-col justify-between overflow-y-auto border-r border-slate-800 bg-[#0D1424] p-6 transition-transform duration-200 lg:translate-x-0 ${
          mobileMenu ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        <div>
          <div className="flex items-center justify-between gap-3">
            <Link
              href="/"
              onClick={() => setMobileMenu(false)}
              className="flex items-center gap-3"
            >
              <div className="rounded-xl bg-cyan-500/10 p-2">
                <ShieldCheck className="text-cyan-400" size={27} />
              </div>

              <span className="text-xl font-bold">
                Survey<span className="text-cyan-400">Trust</span>
              </span>
            </Link>

            <button
              type="button"
              aria-label="Close navigation menu"
              onClick={() => setMobileMenu(false)}
              className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
            >
              <X size={20} />
            </button>
          </div>

          <p className="mb-4 mt-9 text-xs font-semibold uppercase tracking-widest text-slate-500">
            Main Menu
          </p>

          <nav className="space-y-2">
            <a
              href="#overview"
              onClick={() => {
                setActiveSection("overview");
                setMobileMenu(false);
              }}
              className={navItemClass("overview")}
            >
              <LayoutDashboard size={19} />
              Dashboard
            </a>

            <button
              type="button"
              disabled={isScanning}
              onClick={() => {
                setMobileMenu(false);
                runFraudCheck().catch(() => {
                  // Error state handled inside runFraudCheck
                });
              }}
              className="flex w-full items-center gap-3 rounded-xl px-4 py-3 text-slate-400 transition hover:bg-slate-800 hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
            >
              {isScanning ? (
                <LoaderCircle size={19} className="animate-spin text-cyan-400" />
              ) : (
                <Activity size={19} />
              )}
              {isScanning ? "Scanning..." : "New Scan"}
            </button>

            <a
              href="#security"
              onClick={() => {
                setActiveSection("security");
                setMobileMenu(false);
              }}
              className={navItemClass("security")}
            >
              <Lock size={19} />
              Security Checks
            </a>

            <a
              href="#history"
              onClick={() => {
                setActiveSection("history");
                setMobileMenu(false);
              }}
              className={navItemClass("history")}
            >
              <History size={19} />
              Scan History
            </a>

            <Link
              href="/"
              onClick={() => setMobileMenu(false)}
              className="flex items-center gap-3 rounded-xl px-4 py-3 text-slate-400 transition hover:bg-slate-800 hover:text-white"
            >
              <Home size={19} />
              Quick Check
            </Link>
          </nav>
        </div>

        <div className="mt-8 pt-4">
          <div className="rounded-xl border border-slate-800 bg-slate-900 p-4">
            <div className="flex items-center gap-2">
              <ShieldCheck className="text-cyan-400" size={20} />
              <span className="font-semibold">SurveyTrust</span>
            </div>
            <p className="mt-2 text-xs text-slate-500">
              Multi-layer respondent fraud &amp; Turnstile verification.
            </p>
          </div>
        </div>
      </aside>

      {/* Main Content */}
      <main className="min-h-screen lg:ml-64">
        <header className="sticky top-0 z-30 flex items-center justify-between border-b border-slate-800 bg-[#080D19]/95 px-5 py-5 backdrop-blur md:px-8">
          <div className="flex items-center gap-3">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileMenu((prev) => !prev)}
              className="rounded-lg p-1.5 text-slate-300 hover:bg-slate-800 lg:hidden"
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

        <div
          id="overview"
          className="mx-auto max-w-7xl scroll-mt-24 space-y-8 p-5 md:p-8"
        >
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
                externalLoading={isScanning}
                onScan={async () => {
                  await runFraudCheck();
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
          <section id="security" className="scroll-mt-24">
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

                      {item.state === "pending" && (
                        <span className="text-xs text-slate-500">Pending</span>
                      )}

                      {item.state === "neutral" && (
                        <span className="text-xs text-slate-400">
                          {item.label || "Skipped"}
                        </span>
                      )}

                      {item.state === "flagged" && (
                        <span className="flex items-center gap-1 text-xs text-yellow-400">
                          <AlertTriangle size={15} />
                          {item.label || "Flagged"}
                        </span>
                      )}

                      {item.state === "passed" && (
                        <span className="flex items-center gap-1 text-xs text-green-400">
                          <CheckCircle2 size={15} />
                          {item.label || "Passed"}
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
            className="scroll-mt-24 rounded-2xl border border-slate-800 bg-[#0D1424] p-6"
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
                <div className="flex items-start justify-between gap-4 border-b border-slate-800 pb-4">
                  <span className="text-sm text-slate-400">Report ID</span>
                  <span className="break-all text-right font-mono text-xs text-slate-300">
                    {report.id}
                  </span>
                </div>

                <div className="flex justify-between gap-4 border-b border-slate-800 pb-4">
                  <span className="text-sm text-slate-400">
                    Risk Level &amp; Decision
                  </span>
                  <span className="text-sm font-semibold">
                    {report.riskLevel} ({report.decision})
                  </span>
                </div>

                <div className="flex justify-between gap-4 border-b border-slate-800 pb-4">
                  <span className="text-sm text-slate-400">Country</span>
                  <span className="text-sm">
                    {reputation?.country || "Unknown"}
                  </span>
                </div>

                <div className="flex justify-between gap-4 border-b border-slate-800 pb-4">
                  <span className="text-sm text-slate-400">
                    Connection Type
                  </span>
                  <span className="text-sm">
                    {reputation?.connectionType || "Unknown"}
                  </span>
                </div>

                <div className="flex justify-between gap-4 border-b border-slate-800 pb-4">
                  <span className="text-sm text-slate-400">
                    IP vs Browser Timezone
                  </span>
                  <span className="text-right text-sm">
                    {reputation?.timezone || "N/A"} /{" "}
                    {env?.browserTimezone || "N/A"}
                  </span>
                </div>

                <div className="flex justify-between gap-4">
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
                      {history.map((item) => {
                        const badgeClass =
                          item.riskLevel === "High"
                            ? "text-red-400"
                            : item.riskLevel === "Medium"
                            ? "text-yellow-400"
                            : "text-green-400";

                        return (
                          <tr key={item.id}>
                            <td className="py-2.5 pr-4 font-semibold">
                              {item.score}/100
                            </td>
                            <td className={`py-2.5 pr-4 font-medium ${badgeClass}`}>
                              {item.riskLevel} ({item.decision})
                            </td>
                            <td className="py-2.5 pr-4">{item.captchaStatus}</td>
                            <td className="py-2.5 pr-4">{item.country}</td>
                            <td className="py-2.5 text-slate-400">
                              {new Date(item.generatedAt).toLocaleString()}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </section>

          <footer className="border-t border-slate-800 pt-6 text-center text-xs text-slate-500">
            SurveyTrust © 2026. Independent fraud risk assessment. Not
            affiliated with survey providers.
          </footer>
        </div>
      </main>
    </div>
  );
}
