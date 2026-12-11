import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";

import { connectDB } from "@/lib/mongodb";
import { checkIPReputation } from "@/lib/ip-reputation";
import { calculateFraudScore } from "@/lib/fraud-engine";
import { verifyTurnstileToken } from "@/lib/turnstile";
import {
  analyzeRequestSignals,
  extractClientIP,
} from "@/lib/request-signals";
import FraudReport from "@/models/FraudReport";

const fraudCheckSchema = z.object({
  browserSupported: z.boolean(),
  javascriptEnabled: z.boolean(),
  cookiesEnabled: z.boolean(),
  turnstileToken: z.string().max(4096).nullable().optional(),
  webdriver: z.boolean().optional(),
  automationHints: z.array(z.string().max(100)).max(20).optional(),
  timezone: z.string().max(100).nullable().optional(),
  timezoneOffsetMinutes: z.number().int().min(-840).max(840).nullable().optional(),
  language: z.string().max(35).nullable().optional(),
  languages: z.array(z.string().max(35)).max(20).optional(),
  platform: z.string().max(100).nullable().optional(),
  hardwareConcurrency: z.number().int().min(0).max(512).nullable().optional(),
  deviceMemory: z.number().min(0).max(1024).nullable().optional(),
  screenWidth: z.number().int().min(0).max(20000).nullable().optional(),
  screenHeight: z.number().int().min(0).max(20000).nullable().optional(),
  pixelRatio: z.number().min(0).max(16).nullable().optional(),
  touchSupport: z.boolean().nullable().optional(),
  localStorageEnabled: z.boolean().nullable().optional(),
  sessionStorageEnabled: z.boolean().nullable().optional(),
  scanDurationMs: z.number().min(0).max(86400000).nullable().optional(),
});

function formatCaptchaLabel(status: string): string {
  switch (status) {
    case "verified":
      return "Verified";
    case "failed":
      return "Failed";
    case "missing":
      return "Missing";
    default:
      return "Not configured";
  }
}

export async function POST(request: NextRequest) {
  try {
    let requestBody: unknown;

    try {
      requestBody = await request.json();
    } catch {
      return NextResponse.json(
        { success: false, message: "Invalid JSON request" },
        { status: 400 }
      );
    }

    const parsed = fraudCheckSchema.safeParse(requestBody);

    if (!parsed.success) {
      return NextResponse.json(
        { success: false, message: "Invalid browser telemetry payload" },
        { status: 400 }
      );
    }

    const ip = extractClientIP(request.headers);

    if (!ip) {
      return NextResponse.json(
        {
          success: false,
          message: "Unable to identify visitor IP. Check proxy configuration.",
        },
        { status: 400 }
      );
    }

    const userAgent = request.headers.get("user-agent") || "";
    const userLanguage = request.headers.get("accept-language") || "";
    const { turnstileToken, ...browserTelemetry } = parsed.data;

    // Run IP reputation lookup, Turnstile verification, and DB connection concurrently.
    const [ipData, captchaResult, dbStatus] = await Promise.all([
      checkIPReputation(ip, userAgent, userLanguage),
      verifyTurnstileToken(turnstileToken, ip),
      connectDB()
        .then(() => ({ connected: true as const }))
        .catch((err) => ({
          connected: false as const,
          error:
            err instanceof Error ? err.message : "Database connection failed",
        })),
    ]);

    // Check 10-minute submission velocity for this IP when DB is available.
    let recentScansFromIp = 0;
    if (dbStatus.connected) {
      try {
        const tenMinutesAgo = new Date(Date.now() - 10 * 60 * 1000);
        recentScansFromIp = await FraudReport.countDocuments({
          ipAddress: ip,
          createdAt: { $gte: tenMinutesAgo },
        });
      } catch (velocityError) {
        console.warn("Velocity check failed:", velocityError);
      }
    }

    const requestSignals = analyzeRequestSignals({
      headers: request.headers,
      ipData,
      browser: browserTelemetry,
      recentScansFromIp,
    });

    const result = calculateFraudScore(
      ipData,
      {
        ...browserTelemetry,
        captchaStatus: captchaResult.status,
        captchaVerified: captchaResult.verified,
        captchaErrorCodes: captchaResult.errorCodes,
      },
      requestSignals
    );

    let reportId = `ephemeral-${crypto.randomUUID()}`;
    let generatedAt: Date = new Date();
    let persisted = false;
    let persistenceWarning: string | undefined = dbStatus.connected
      ? undefined
      : "MongoDB unavailable (check Atlas IP whitelist); returning non-persisted assessment.";

    if (dbStatus.connected) {
      try {
        const savedReport = await FraudReport.create({
          ipAddress: ip,
          score: result.score,
          riskLevel: result.riskLevel,
          decision: result.decision,
          confidence: result.confidence,
          categoryScores: result.categoryScores,
          ipqsScore: ipData.isLocalFallback ? null : ipData.fraud_score,
          vpn: ipData.vpn,
          proxy: ipData.proxy,
          tor: ipData.tor,
          activeVpn: ipData.active_vpn,
          activeTor: ipData.active_tor,
          botStatus: ipData.bot_status,
          isCrawler: ipData.is_crawler,
          recentAbuse: ipData.recent_abuse,
          datacenter: requestSignals.datacenterConnection,
          webdriver: Boolean(
            browserTelemetry.webdriver ||
              (browserTelemetry.automationHints &&
                browserTelemetry.automationHints.length > 0)
          ),
          captchaStatus: captchaResult.status,
          captchaErrorCodes: captchaResult.errorCodes,
          country: ipData.country_code,
          connectionType: ipData.connection_type,
          timezone: ipData.timezone,
          browserTimezone: browserTelemetry.timezone ?? undefined,
          isp: ipData.ISP,
          organization: ipData.organization,
          asn: ipData.ASN,
          scoreSource: result.scoreSource,
          factors: result.factors,
          ipqsRequestId: ipData.request_id,
        });

        reportId = savedReport._id.toString();
        generatedAt = savedReport.createdAt;
        persisted = true;
      } catch (saveError) {
        console.warn("Failed to persist FraudReport:", saveError);
        persistenceWarning =
          "Unable to save report to MongoDB; returning non-persisted assessment.";
      }
    }

    return NextResponse.json({
      success: true,
      message: "Fraud assessment completed successfully",
      persisted,
      persistenceWarning,
      report: {
        id: reportId,
        persisted,
        persistenceWarning,
        score: result.score,
        riskLevel: result.riskLevel,
        decision: result.decision,
        confidence: result.confidence,
        categoryScores: result.categoryScores,
        factors: result.factors,
        scoreSource: result.scoreSource,
        ipReputation: {
          fraudScore: ipData.fraud_score,
          isLocalFallback: Boolean(ipData.isLocalFallback),
          vpn: ipData.vpn,
          proxy: ipData.proxy,
          tor: ipData.tor,
          activeVpn: ipData.active_vpn,
          activeTor: ipData.active_tor,
          botStatus: ipData.bot_status,
          isCrawler: ipData.is_crawler,
          recentAbuse: ipData.recent_abuse,
          datacenter: requestSignals.datacenterConnection,
          country: ipData.country_code,
          connectionType: ipData.connection_type,
          timezone: ipData.timezone,
          isp: ipData.ISP,
        },
        environmentChecks: {
          webdriver: Boolean(
            browserTelemetry.webdriver ||
              (browserTelemetry.automationHints &&
                browserTelemetry.automationHints.length > 0)
          ),
          suspiciousUserAgent: requestSignals.suspiciousUserAgent,
          timezoneMismatch: requestSignals.timezoneMismatch,
          platformMismatch: requestSignals.platformMismatch,
          recentScansFromIp,
          browserTimezone: browserTelemetry.timezone ?? null,
        },
        captchaStatus: formatCaptchaLabel(captchaResult.status),
        captchaDetail: {
          status: captchaResult.status,
          verified: captchaResult.verified,
          errorCodes: captchaResult.errorCodes,
        },
        generatedAt,
      },
    });
  } catch (error) {
    console.error("FRAUD CHECK ERROR:", error);

    return NextResponse.json(
      {
        success: false,
        message:
          error instanceof Error
            ? error.message
            : "Unable to complete fraud check",
      },
      { status: 500 }
    );
  }
}

export async function GET(request: NextRequest) {
  try {
    await connectDB();

    const limitParam = Number(request.nextUrl.searchParams.get("limit") || "5");
    const limit = Number.isFinite(limitParam)
      ? Math.min(20, Math.max(1, Math.floor(limitParam)))
      : 5;

    const reports = await FraudReport.find({})
      .sort({ createdAt: -1 })
      .limit(limit)
      .select(
        "_id score riskLevel decision confidence captchaStatus country connectionType createdAt"
      )
      .lean();

    return NextResponse.json({
      success: true,
      dbConnected: true,
      reports: reports.map((r) => ({
        id: String(r._id),
        score: r.score,
        riskLevel: r.riskLevel,
        decision: r.decision ?? "Allow",
        confidence: r.confidence ?? "Medium",
        captchaStatus: formatCaptchaLabel(r.captchaStatus ?? "not_configured"),
        country: r.country ?? "Unknown",
        connectionType: r.connectionType ?? "Unknown",
        generatedAt: r.createdAt,
      })),
    });
  } catch (error) {
    console.warn("FETCH REPORTS WARNING:", error);
    return NextResponse.json({
      success: true,
      dbConnected: false,
      reports: [],
    });
  }
}
