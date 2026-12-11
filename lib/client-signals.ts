import type { BrowserTelemetry } from "./request-signals";

function testStorage(type: "localStorage" | "sessionStorage"): boolean {
  try {
    const storage = window[type];
    const key = "__st_probe__";
    storage.setItem(key, "1");
    storage.removeItem(key);
    return true;
  } catch {
    return false;
  }
}

function detectAutomationHints(): string[] {
  if (typeof window === "undefined") return [];

  const hints: string[] = [];
  const win = window as unknown as Record<string, unknown>;
  const doc = document as unknown as Record<string, unknown>;

  const windowMarkers: Array<[string, string]> = [
    ["__playwright", "playwright"],
    ["__pw_manual", "playwright-manual"],
    ["__puppeteer_evaluation_script__", "puppeteer"],
    ["callPhantom", "phantomjs"],
    ["_phantom", "phantomjs"],
    ["__selenium_unwrapped", "selenium"],
    ["__webdriver_evaluate", "webdriver"],
    ["__driver_evaluate", "webdriver"],
    ["domAutomation", "dom-automation"],
    ["domAutomationController", "dom-automation"],
  ];

  for (const [prop, label] of windowMarkers) {
    if (prop in win && win[prop] !== undefined) {
      if (!hints.includes(label)) {
        hints.push(label);
      }
    }
  }

  if ("__webdriver_script_fn" in doc) {
    hints.push("webdriver-doc");
  }

  if (/HeadlessChrome/i.test(navigator.userAgent)) {
    hints.push("headless-ua");
  }

  if (Array.isArray(navigator.languages) && navigator.languages.length === 0) {
    hints.push("empty-languages");
  }

  return hints;
}

export function collectClientSignals(
  pageLoadedAtPerfMs?: number
): BrowserTelemetry {
  let timezone: string | null = null;
  try {
    timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || null;
  } catch {
    timezone = null;
  }

  const nav = navigator as Navigator & {
    deviceMemory?: number;
  };

  const scanDurationMs =
    typeof pageLoadedAtPerfMs === "number" && pageLoadedAtPerfMs > 0
      ? Math.max(0, Math.round(performance.now() - pageLoadedAtPerfMs))
      : null;

  return {
    browserSupported: Boolean(navigator.userAgent),
    javascriptEnabled: true,
    cookiesEnabled: navigator.cookieEnabled,
    webdriver: Boolean(navigator.webdriver),
    automationHints: detectAutomationHints(),
    timezone,
    timezoneOffsetMinutes: new Date().getTimezoneOffset(),
    language: navigator.language || null,
    languages: Array.isArray(navigator.languages)
      ? Array.from(navigator.languages).slice(0, 10)
      : [],
    platform: navigator.platform || null,
    hardwareConcurrency:
      typeof navigator.hardwareConcurrency === "number"
        ? navigator.hardwareConcurrency
        : null,
    deviceMemory:
      typeof nav.deviceMemory === "number" ? nav.deviceMemory : null,
    screenWidth: typeof window.screen?.width === "number" ? window.screen.width : null,
    screenHeight:
      typeof window.screen?.height === "number" ? window.screen.height : null,
    pixelRatio:
      typeof window.devicePixelRatio === "number"
        ? window.devicePixelRatio
        : null,
    touchSupport:
      typeof navigator.maxTouchPoints === "number"
        ? navigator.maxTouchPoints > 0
        : null,
    localStorageEnabled: testStorage("localStorage"),
    sessionStorageEnabled: testStorage("sessionStorage"),
    scanDurationMs,
  };
}
