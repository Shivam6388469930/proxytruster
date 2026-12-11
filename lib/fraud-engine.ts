import type { IPReputation } from "./ip-reputation";
import type { BrowserTelemetry, RequestSignals } from "./request-signals";
import type { CaptchaStatus } from "./turnstile";

export interface BrowserSignals extends BrowserTelemetry {
  captchaStatus: CaptchaStatus;
  captchaVerified: boolean | null;
  captchaErrorCodes?: string[];
}

export interface RiskFactor {
  name: string;
  points: number;
  category: "network" | "captcha" | "device" | "consistency";
  status: "success" | "warning" | "danger" | "info";
  description: string;
}

export interface CategoryScores {
  network: number;
  captcha: number;
  device: number;
  consistency: number;
}

export type RiskLevel = "Low" | "Medium" | "High";
export type FraudDecision = "Allow" | "Challenge" | "Block";
export type ConfidenceLevel = "Low" | "Medium" | "High";

export interface FraudAssessment {
  score: number;
  riskLevel: RiskLevel;
  decision: FraudDecision;
  confidence: ConfidenceLevel;
  categoryScores: CategoryScores;
  factors: RiskFactor[];
  scoreSource: string;
}

const DEFAULT_REQUEST_SIGNALS: RequestSignals = {
  suspiciousUserAgent: false,
  missingAcceptLanguage: false,
  timezoneMismatch: false,
  timezoneOffsetDiffMinutes: null,
  languageMismatch: false,
  platformMismatch: false,
  datacenterConnection: false,
  recentScansFromIp: 0,
};

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

export function calculateFraudScore(
  ipData: IPReputation,
  browser: BrowserSignals,
  requestSignals: RequestSignals = DEFAULT_REQUEST_SIGNALS
): FraudAssessment {
  const factors: RiskFactor[] = [];

  let networkPoints = 0;
  let captchaPoints = 0;
  let devicePoints = 0;
  let consistencyPoints = 0;

  // 1. Network & IP Intelligence
  if (ipData.isLocalFallback) {
    factors.push({
      name: "Local development IP",
      points: 0,
      category: "network",
      status: "info",
      description:
        "Loopback or private IP detected; external IPQS reputation lookup was skipped.",
    });
  } else {
    const clampedIpqs = clamp(ipData.fraud_score, 0, 100);
    const ipqsContribution = Math.round(clampedIpqs * 0.45);

    if (ipqsContribution > 0) {
      networkPoints += ipqsContribution;

      if (clampedIpqs >= 75) {
        factors.push({
          name: "Suspicious IP reputation",
          points: ipqsContribution,
          category: "network",
          status: clampedIpqs >= 90 ? "danger" : "warning",
          description: `IPQS returned an elevated reputation score of ${clampedIpqs}/100.`,
        });
      } else if (clampedIpqs >= 30) {
        factors.push({
          name: "Moderate IP risk score",
          points: ipqsContribution,
          category: "network",
          status: "info",
          description: `IPQS returned a baseline reputation score of ${clampedIpqs}/100.`,
        });
      } else {
        factors.push({
          name: "Baseline IP reputation",
          points: ipqsContribution,
          category: "network",
          status: "info",
          description: `IPQS returned a low baseline score of ${clampedIpqs}/100.`,
        });
      }
    } else {
      factors.push({
        name: "Clean IP reputation",
        points: 0,
        category: "network",
        status: "success",
        description: "IPQS returned a clean reputation score of 0/100.",
      });
    }
  }

  if (ipData.tor || ipData.active_tor) {
    const pts = ipData.active_tor ? 30 : 26;
    networkPoints += pts;
    factors.push({
      name: ipData.active_tor ? "Active Tor exit node" : "Tor connection detected",
      points: pts,
      category: "network",
      status: "danger",
      description: "Traffic is routed through a known Tor anonymization node.",
    });
  }

  if (ipData.vpn || ipData.active_vpn) {
    const pts = ipData.active_vpn ? 20 : 16;
    networkPoints += pts;
    factors.push({
      name: ipData.active_vpn ? "Active VPN detected" : "VPN detected",
      points: pts,
      category: "network",
      status: "warning",
      description: "The IP address belongs to a commercial or active VPN provider.",
    });
  }

  if (ipData.proxy) {
    const pts = 14;
    networkPoints += pts;
    factors.push({
      name: "Proxy detected",
      points: pts,
      category: "network",
      status: "warning",
      description: "The IP address is associated with an open or residential proxy.",
    });
  }

  if (requestSignals.datacenterConnection) {
    const pts = 12;
    networkPoints += pts;
    factors.push({
      name: "Datacenter / hosting IP",
      points: pts,
      category: "network",
      status: "warning",
      description:
        "Connection originates from a cloud or hosting provider rather than a residential ISP.",
    });
  }

  if (ipData.bot_status || ipData.is_crawler || ipData.security_scanner) {
    const pts = 22;
    networkPoints += pts;
    factors.push({
      name: "Bot / automated IP activity",
      points: pts,
      category: "network",
      status: "danger",
      description:
        "IP intelligence flagged recent automated bot, crawler, or scanner activity.",
    });
  }

  if (
    ipData.recent_abuse ||
    ipData.frequent_abuser ||
    ipData.high_risk_attacks
  ) {
    const pts = ipData.frequent_abuser || ipData.high_risk_attacks ? 16 : 12;
    networkPoints += pts;
    factors.push({
      name:
        ipData.frequent_abuser || ipData.high_risk_attacks
          ? "Frequent abuse history"
          : "Recent abuse history",
      points: pts,
      category: "network",
      status: "danger",
      description: "Recent malicious or abusive traffic has been reported from this IP.",
    });
  }

  if (
    ipData.trusted_network &&
    !ipData.vpn &&
    !ipData.proxy &&
    !ipData.tor &&
    !ipData.recent_abuse
  ) {
    networkPoints -= 5;
    factors.push({
      name: "Trusted ISP network",
      points: -5,
      category: "network",
      status: "success",
      description: "IP belongs to a recognized residential or trusted enterprise network.",
    });
  }

  // 2. CAPTCHA & Human Verification
  if (browser.captchaStatus === "verified") {
    captchaPoints -= 8;
    factors.push({
      name: "Turnstile CAPTCHA verified",
      points: -8,
      category: "captcha",
      status: "success",
      description:
        "Cloudflare Turnstile server-side challenge passed, reducing overall risk.",
    });
  } else if (browser.captchaStatus === "failed") {
    captchaPoints += 25;
    const errorSuffix =
      browser.captchaErrorCodes && browser.captchaErrorCodes.length > 0
        ? ` (${browser.captchaErrorCodes.join(", ")})`
        : "";
    factors.push({
      name: "Turnstile CAPTCHA failed",
      points: 25,
      category: "captcha",
      status: "danger",
      description: `CAPTCHA verification failed or token was invalid/replayed${errorSuffix}.`,
    });
  } else if (browser.captchaStatus === "missing") {
    captchaPoints += 20;
    factors.push({
      name: "CAPTCHA not completed",
      points: 20,
      category: "captcha",
      status: "warning",
      description:
        "Assessment was submitted without a valid Turnstile verification token.",
    });
  } else {
    factors.push({
      name: "CAPTCHA not configured",
      points: 0,
      category: "captcha",
      status: "info",
      description: "Turnstile verification keys are not configured on the server.",
    });
  }

  // 3. Device & Automation Integrity
  const automationHints = browser.automationHints ?? [];
  if (browser.webdriver || automationHints.length > 0) {
    const pts = 30;
    devicePoints += pts;
    const hintText =
      automationHints.length > 0
        ? `Artifacts: ${automationHints.join(", ")}.`
        : "navigator.webdriver is true.";
    factors.push({
      name: "Browser automation detected",
      points: pts,
      category: "device",
      status: "danger",
      description: `Headless or scripted browser automation signals found. ${hintText}`,
    });
  }

  if (requestSignals.suspiciousUserAgent) {
    const pts = 25;
    devicePoints += pts;
    factors.push({
      name: "Suspicious User-Agent",
      points: pts,
      category: "device",
      status: "danger",
      description:
        requestSignals.suspiciousUserAgentReason ||
        "HTTP User-Agent matches a scripted or automated client.",
    });
  }

  if (!browser.browserSupported) {
    devicePoints += 8;
    factors.push({
      name: "Unsupported browser",
      points: 8,
      category: "device",
      status: "warning",
      description: "Browser failed standard environment capability checks.",
    });
  }

  if (!browser.javascriptEnabled) {
    devicePoints += 15;
    factors.push({
      name: "JavaScript disabled",
      points: 15,
      category: "device",
      status: "warning",
      description: "JavaScript execution was not confirmed.",
    });
  }

  if (!browser.cookiesEnabled) {
    devicePoints += 5;
    factors.push({
      name: "Cookies disabled",
      points: 5,
      category: "device",
      status: "info",
      description: "Browser cookies are disabled or blocked.",
    });
  }

  if (
    browser.localStorageEnabled === false ||
    browser.sessionStorageEnabled === false
  ) {
    devicePoints += 4;
    factors.push({
      name: "Web storage restricted",
      points: 4,
      category: "device",
      status: "info",
      description: "localStorage or sessionStorage is unavailable in this browser session.",
    });
  }

  if (
    typeof browser.scanDurationMs === "number" &&
    browser.scanDurationMs >= 0 &&
    browser.scanDurationMs < 250
  ) {
    devicePoints += 10;
    factors.push({
      name: "Automated submission timing",
      points: 10,
      category: "device",
      status: "warning",
      description: `Scan submitted unusually fast (${Math.round(browser.scanDurationMs)}ms after page load).`,
    });
  }

  // 4. Environment Consistency & Velocity
  if (requestSignals.timezoneMismatch) {
    consistencyPoints += 14;
    const diffHours =
      requestSignals.timezoneOffsetDiffMinutes !== null
        ? ` (~${(requestSignals.timezoneOffsetDiffMinutes / 60).toFixed(1)}h offset difference)`
        : "";
    factors.push({
      name: "IP & browser timezone mismatch",
      points: 14,
      category: "consistency",
      status: "warning",
      description: `Browser timezone (${browser.timezone || "unknown"}) does not align with IP geolocation timezone (${ipData.timezone || "unknown"})${diffHours}.`,
    });
  }

  if (requestSignals.platformMismatch) {
    consistencyPoints += 12;
    factors.push({
      name: "OS / platform mismatch",
      points: 12,
      category: "consistency",
      status: "warning",
      description:
        requestSignals.platformMismatchReason ||
        "Reported browser platform conflicts with HTTP User-Agent.",
    });
  }

  if (requestSignals.languageMismatch) {
    consistencyPoints += 6;
    factors.push({
      name: "Language header mismatch",
      points: 6,
      category: "consistency",
      status: "info",
      description:
        "HTTP Accept-Language header differs from navigator.language.",
    });
  }

  if (requestSignals.missingAcceptLanguage) {
    consistencyPoints += 6;
    factors.push({
      name: "Missing Accept-Language header",
      points: 6,
      category: "consistency",
      status: "info",
      description:
        "Request lacked a standard browser Accept-Language header.",
    });
  }

  if (requestSignals.recentScansFromIp >= 5) {
    consistencyPoints += 12;
    factors.push({
      name: "High scan velocity",
      points: 12,
      category: "consistency",
      status: "warning",
      description: `${requestSignals.recentScansFromIp} recent checks detected from this IP within the last 10 minutes.`,
    });
  }

  // Compute total score and normalized 0..100 category subscores.
  const rawTotal =
    networkPoints + captchaPoints + devicePoints + consistencyPoints;
  const score = clamp(Math.round(rawTotal), 0, 100);

  const categoryScores: CategoryScores = {
    network: clamp(Math.round(Math.max(0, networkPoints) * 1.25), 0, 100),
    captcha:
      browser.captchaStatus === "failed"
        ? 100
        : browser.captchaStatus === "missing"
        ? 80
        : 0,
    device: clamp(Math.round((Math.max(0, devicePoints) / 55) * 100), 0, 100),
    consistency: clamp(
      Math.round((Math.max(0, consistencyPoints) / 40) * 100),
      0,
      100
    ),
  };

  const riskLevel: RiskLevel =
    score >= 65 ? "High" : score >= 30 ? "Medium" : "Low";

  const decision: FraudDecision =
    riskLevel === "High"
      ? "Block"
      : riskLevel === "Medium"
      ? "Challenge"
      : "Allow";

  // Confidence reflects how many independent signal layers contributed.
  let activeLayers = 1; // Request signals always present
  if (!ipData.isLocalFallback) activeLayers += 1;
  if (browser.captchaStatus !== "not_configured") activeLayers += 1;
  if (browser.timezone || browser.platform) activeLayers += 1;

  const confidence: ConfidenceLevel =
    activeLayers >= 4 ? "High" : activeLayers >= 2 ? "Medium" : "Low";

  return {
    score,
    riskLevel,
    decision,
    confidence,
    categoryScores,
    factors,
    scoreSource: "Multi-layer IPQS + Turnstile + Telemetry Engine",
  };
}
