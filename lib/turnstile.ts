export type CaptchaStatus = "verified" | "failed" | "missing" | "not_configured";

export interface CaptchaVerificationResult {
  status: CaptchaStatus;
  verified: boolean | null;
  errorCodes: string[];
  challengeTimestamp?: string;
  hostname?: string;
  action?: string;
}

interface TurnstileSiteverifyResponse {
  success: boolean;
  "error-codes"?: string[];
  challenge_ts?: string;
  hostname?: string;
  action?: string;
}

/**
 * Verifies a Cloudflare Turnstile response token server-side.
 * Never trusts client-claimed verification state.
 */
export async function verifyTurnstileToken(
  token: string | null | undefined,
  remoteIp?: string | null
): Promise<CaptchaVerificationResult> {
  const secretKey = process.env.TURNSTILE_SECRET_KEY;

  if (!secretKey) {
    return {
      status: "not_configured",
      verified: null,
      errorCodes: [],
    };
  }

  const trimmedToken = typeof token === "string" ? token.trim() : "";

  if (!trimmedToken) {
    return {
      status: "missing",
      verified: false,
      errorCodes: ["missing-input-response"],
    };
  }

  try {
    const body = new URLSearchParams({
      secret: secretKey,
      response: trimmedToken,
    });

    if (remoteIp) {
      body.set("remoteip", remoteIp);
    }

    const response = await fetch(
      "https://challenges.cloudflare.com/turnstile/v0/siteverify",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: body.toString(),
        cache: "no-store",
        signal: AbortSignal.timeout(10000),
      }
    );

    if (!response.ok) {
      return {
        status: "failed",
        verified: false,
        errorCodes: [`http-${response.status}`],
      };
    }

    const data = (await response.json()) as TurnstileSiteverifyResponse;

    if (data.success === true) {
      return {
        status: "verified",
        verified: true,
        errorCodes: [],
        challengeTimestamp: data.challenge_ts,
        hostname: data.hostname,
        action: data.action,
      };
    }

    return {
      status: "failed",
      verified: false,
      errorCodes: Array.isArray(data["error-codes"])
        ? data["error-codes"]
        : ["verification-failed"],
    };
  } catch (error) {
    console.error("TURNSTILE VERIFY ERROR:", error);

    return {
      status: "failed",
      verified: false,
      errorCodes: ["verification-request-failed"],
    };
  }
}
