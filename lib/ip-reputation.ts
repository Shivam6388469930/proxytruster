import { isIP } from "node:net";

export interface IPReputation {
  success: boolean;
  message?: string;
  isLocalFallback?: boolean;
  fraud_score: number;
  proxy: boolean;
  vpn: boolean;
  tor: boolean;
  active_vpn: boolean;
  active_tor: boolean;
  recent_abuse: boolean;
  bot_status: boolean;
  is_crawler: boolean;
  connection_type?: string;
  country_code?: string;
  region?: string;
  city?: string;
  timezone?: string;
  ISP?: string;
  organization?: string;
  ASN?: number;
  mobile?: boolean;
  host?: string;
  high_risk_attacks?: boolean;
  shared_connection?: boolean;
  dynamic_connection?: boolean;
  security_scanner?: boolean;
  trusted_network?: boolean;
  frequent_abuser?: boolean;
  abuse_velocity?: string;
  request_id?: string;
}

export function normalizeIP(raw: string | null | undefined): string | null {
  if (!raw) return null;
  let candidate = raw.trim();
  if (candidate.startsWith("::ffff:")) {
    candidate = candidate.slice(7);
  }
  return isIP(candidate) ? candidate : null;
}

export function isPrivateOrLoopbackIP(ip: string): boolean {
  const normalized = normalizeIP(ip);
  if (!normalized) return false;

  if (
    normalized === "::1" ||
    normalized === "0:0:0:0:0:0:0:1" ||
    normalized.startsWith("fe80:") ||
    normalized.startsWith("fc") ||
    normalized.startsWith("fd")
  ) {
    return true;
  }

  if (normalized.includes(".")) {
    const parts = normalized.split(".").map(Number);
    if (parts.length !== 4 || parts.some(Number.isNaN)) return false;

    const [a, b] = parts;
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 169 && b === 254) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }

  return false;
}

export async function checkIPReputation(
  ip: string,
  userAgent?: string,
  userLanguage?: string
): Promise<IPReputation> {
  const normalizedIp = normalizeIP(ip);

  if (!normalizedIp) {
    throw new Error("Invalid IP address");
  }

  if (isPrivateOrLoopbackIP(normalizedIp)) {
    return {
      success: true,
      isLocalFallback: true,
      message: "Local or private network IP; external IPQS lookup skipped",
      fraud_score: 0,
      proxy: false,
      vpn: false,
      tor: false,
      active_vpn: false,
      active_tor: false,
      recent_abuse: false,
      bot_status: false,
      is_crawler: false,
      connection_type: "Local",
      country_code: "LOCAL",
    };
  }

  const apiKey = process.env.IPQS_API_KEY;

  if (!apiKey) {
    throw new Error("IPQS_API_KEY is missing");
  }

  const response = await fetch(
    "https://www.ipqualityscore.com/api/json/ip",
    {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "IPQS-KEY": apiKey,
      },
      body: JSON.stringify({
        ip: normalizedIp,
        strictness: 1,
        allow_public_access_points: true,
        user_agent: userAgent,
        user_language: userLanguage,
      }),
      cache: "no-store",
      signal: AbortSignal.timeout(15000),
    }
  );

  if (!response.ok) {
    throw new Error(`IPQS HTTP error: ${response.status}`);
  }

  const data = await response.json();

  if (data.success !== true) {
    throw new Error(data.message || "IPQS lookup failed");
  }

  return {
    success: true,
    isLocalFallback: false,
    message: data.message,
    fraud_score: Number(data.fraud_score ?? 0),
    proxy: Boolean(data.proxy),
    vpn: Boolean(data.vpn),
    tor: Boolean(data.tor),
    active_vpn: Boolean(data.active_vpn),
    active_tor: Boolean(data.active_tor),
    recent_abuse: Boolean(data.recent_abuse),
    bot_status: Boolean(data.bot_status),
    is_crawler: Boolean(data.is_crawler),
    connection_type: data.connection_type,
    country_code: data.country_code,
    region: data.region,
    city: data.city,
    timezone: data.timezone,
    ISP: data.ISP,
    organization: data.organization,
    ASN: typeof data.ASN === "number" ? data.ASN : undefined,
    mobile: typeof data.mobile === "boolean" ? data.mobile : undefined,
    host: data.host,
    high_risk_attacks: Boolean(data.high_risk_attacks),
    shared_connection: Boolean(data.shared_connection),
    dynamic_connection: Boolean(data.dynamic_connection),
    security_scanner: Boolean(data.security_scanner),
    trusted_network: Boolean(data.trusted_network),
    frequent_abuser: Boolean(data.frequent_abuser),
    abuse_velocity: data.abuse_velocity,
    request_id: data.request_id,
  };
}
