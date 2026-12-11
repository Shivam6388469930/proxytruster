import { normalizeIP, type IPReputation } from "./ip-reputation";

export interface BrowserTelemetry {
  browserSupported: boolean;
  javascriptEnabled: boolean;
  cookiesEnabled: boolean;
  webdriver?: boolean;
  automationHints?: string[];
  timezone?: string | null;
  timezoneOffsetMinutes?: number | null;
  language?: string | null;
  languages?: string[];
  platform?: string | null;
  hardwareConcurrency?: number | null;
  deviceMemory?: number | null;
  screenWidth?: number | null;
  screenHeight?: number | null;
  pixelRatio?: number | null;
  touchSupport?: boolean | null;
  localStorageEnabled?: boolean | null;
  sessionStorageEnabled?: boolean | null;
  scanDurationMs?: number | null;
}

export interface RequestSignals {
  suspiciousUserAgent: boolean;
  suspiciousUserAgentReason?: string;
  missingAcceptLanguage: boolean;
  timezoneMismatch: boolean;
  timezoneOffsetDiffMinutes: number | null;
  languageMismatch: boolean;
  platformMismatch: boolean;
  platformMismatchReason?: string;
  datacenterConnection: boolean;
  recentScansFromIp: number;
}

const AUTOMATION_UA_PATTERNS: Array<{ pattern: RegExp; label: string }> = [
  { pattern: /headlesschrome/i, label: "HeadlessChrome" },
  { pattern: /phantomjs/i, label: "PhantomJS" },
  { pattern: /selenium|webdriver/i, label: "Selenium/WebDriver" },
  { pattern: /playwright/i, label: "Playwright" },
  { pattern: /puppeteer/i, label: "Puppeteer" },
  { pattern: /\b(curl|wget|python-requests|python-urllib|axios|node-fetch|undici|go-http-client|scrapy|httpie)\b/i, label: "Scripted HTTP client" },
  { pattern: /\b(bot|crawler|spider|slurp|mediapartners)\b/i, label: "Automated crawler" },
];

export function extractClientIP(
  headers: Headers,
  allowLocalFallback = process.env.NODE_ENV !== "production"
): string | null {
  const directCandidates = [
    headers.get("cf-connecting-ip"),
    headers.get("true-client-ip"),
    headers.get("x-real-ip"),
    headers.get("x-vercel-forwarded-for"),
  ];

  for (const candidate of directCandidates) {
    const normalized = normalizeIP(candidate);
    if (normalized) {
      return normalized;
    }
  }

  const forwarded = headers.get("x-forwarded-for");
  if (forwarded) {
    for (const part of forwarded.split(",")) {
      const normalized = normalizeIP(part);
      if (normalized) {
        return normalized;
      }
    }
  }

  return allowLocalFallback ? "127.0.0.1" : null;
}

function getTimezoneOffsetMinutesAtNow(timeZone: string): number | null {
  try {
    const parts = new Intl.DateTimeFormat("en-US", {
      timeZone,
      timeZoneName: "shortOffset",
    }).formatToParts(new Date());

    const offsetLabel = parts.find((p) => p.type === "timeZoneName")?.value;
    if (!offsetLabel) return null;
    if (offsetLabel === "GMT" || offsetLabel === "UTC") return 0;

    const match = offsetLabel.match(/^GMT([+-])(\d{1,2})(?::?(\d{2}))?$/);
    if (!match) return null;

    const sign = match[1] === "-" ? -1 : 1;
    const hours = Number(match[2]);
    const minutes = Number(match[3] ?? "0");
    return sign * (hours * 60 + minutes);
  } catch {
    return null;
  }
}

export function compareTimezones(
  ipTimezone?: string,
  browserTimezone?: string | null
): { mismatch: boolean; diffMinutes: number | null } {
  if (!ipTimezone || !browserTimezone) {
    return { mismatch: false, diffMinutes: null };
  }

  const ipOffset = getTimezoneOffsetMinutesAtNow(ipTimezone);
  const browserOffset = getTimezoneOffsetMinutesAtNow(browserTimezone);

  if (ipOffset === null || browserOffset === null) {
    return { mismatch: false, diffMinutes: null };
  }

  const diffMinutes = Math.abs(ipOffset - browserOffset);
  // Allow up to 60 minutes difference for border zones or DST edges.
  return {
    mismatch: diffMinutes > 60,
    diffMinutes,
  };
}

function detectPlatformMismatch(
  userAgent: string,
  platform?: string | null
): { mismatch: boolean; reason?: string } {
  if (!userAgent || !platform) {
    return { mismatch: false };
  }

  const ua = userAgent.toLowerCase();
  const plat = platform.toLowerCase();

  if (ua.includes("windows") && !plat.includes("win")) {
    return {
      mismatch: true,
      reason: `User-Agent reports Windows while navigator.platform reports "${platform}".`,
    };
  }

  if (ua.includes("iphone") && !plat.includes("iphone")) {
    return {
      mismatch: true,
      reason: `User-Agent reports iPhone while navigator.platform reports "${platform}".`,
    };
  }

  if (ua.includes("macintosh") && !plat.includes("mac")) {
    return {
      mismatch: true,
      reason: `User-Agent reports macOS while navigator.platform reports "${platform}".`,
    };
  }

  return { mismatch: false };
}

function detectLanguageMismatch(
  acceptLanguage: string,
  browserLanguage?: string | null
): boolean {
  if (!acceptLanguage || !browserLanguage) {
    return false;
  }

  const headerPrimary = acceptLanguage
    .split(",")[0]
    ?.trim()
    .split(";")[0]
    ?.split("-")[0]
    ?.toLowerCase();

  const browserPrimary = browserLanguage.trim().split("-")[0]?.toLowerCase();

  if (!headerPrimary || !browserPrimary || headerPrimary === "*") {
    return false;
  }

  return headerPrimary !== browserPrimary;
}

export function analyzeRequestSignals(params: {
  headers: Headers;
  ipData: IPReputation;
  browser: BrowserTelemetry;
  recentScansFromIp: number;
}): RequestSignals {
  const { headers, ipData, browser, recentScansFromIp } = params;

  const userAgent = headers.get("user-agent") || "";
  const acceptLanguage = headers.get("accept-language") || "";

  let suspiciousUserAgent = false;
  let suspiciousUserAgentReason: string | undefined;

  if (!userAgent.trim()) {
    suspiciousUserAgent = true;
    suspiciousUserAgentReason = "Missing HTTP User-Agent header.";
  } else {
    for (const entry of AUTOMATION_UA_PATTERNS) {
      if (entry.pattern.test(userAgent)) {
        suspiciousUserAgent = true;
        suspiciousUserAgentReason = `User-Agent matched automation signature (${entry.label}).`;
        break;
      }
    }
  }

  const tzComparison = compareTimezones(ipData.timezone, browser.timezone);
  const platformCheck = detectPlatformMismatch(userAgent, browser.platform);
  const languageMismatch = detectLanguageMismatch(
    acceptLanguage,
    browser.language
  );

  const datacenterConnection =
    ipData.connection_type?.toLowerCase() === "data center" ||
    ipData.connection_type?.toLowerCase() === "datacenter";

  return {
    suspiciousUserAgent,
    suspiciousUserAgentReason,
    missingAcceptLanguage: !acceptLanguage.trim(),
    timezoneMismatch: tzComparison.mismatch,
    timezoneOffsetDiffMinutes: tzComparison.diffMinutes,
    languageMismatch,
    platformMismatch: platformCheck.mismatch,
    platformMismatchReason: platformCheck.reason,
    datacenterConnection,
    recentScansFromIp,
  };
}
