"use client";

import { useEffect, useRef, useState } from "react";
import { ShieldCheck, ShieldAlert, LoaderCircle, Lock } from "lucide-react";

interface TurnstileApi {
  render: (
    container: HTMLElement,
    options: {
      sitekey: string;
      theme?: "light" | "dark" | "auto";
      callback?: (token: string) => void;
      "expired-callback"?: () => void;
      "error-callback"?: (errorCode?: string) => void;
    }
  ) => string;
  reset: (widgetId?: string) => void;
  remove: (widgetId?: string) => void;
}

declare global {
  interface Window {
    turnstile?: TurnstileApi;
  }
}

let turnstileLoadPromise: Promise<TurnstileApi> | null = null;

function loadTurnstileScript(): Promise<TurnstileApi> {
  if (typeof window === "undefined") {
    return Promise.reject(new Error("Window unavailable"));
  }

  if (window.turnstile) {
    return Promise.resolve(window.turnstile);
  }

  if (!turnstileLoadPromise) {
    turnstileLoadPromise = new Promise<TurnstileApi>((resolve, reject) => {
      const existing = document.querySelector<HTMLScriptElement>(
        'script[data-turnstile-script="true"]'
      );

      if (existing) {
        existing.addEventListener("load", () => {
          if (window.turnstile) resolve(window.turnstile);
          else reject(new Error("Turnstile failed to initialize"));
        });
        existing.addEventListener("error", () => {
          turnstileLoadPromise = null;
          reject(new Error("Failed to load Turnstile script"));
        });
        return;
      }

      const script = document.createElement("script");
      script.src =
        "https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit";
      script.async = true;
      script.defer = true;
      script.dataset.turnstileScript = "true";

      script.onload = () => {
        if (window.turnstile) {
          resolve(window.turnstile);
        } else {
          turnstileLoadPromise = null;
          reject(new Error("Turnstile API unavailable after script load"));
        }
      };

      script.onerror = () => {
        turnstileLoadPromise = null;
        reject(new Error("Unable to load Cloudflare Turnstile"));
      };

      document.head.appendChild(script);
    });
  }

  return turnstileLoadPromise;
}

export type TurnstileWidgetState =
  | "loading"
  | "ready"
  | "verified"
  | "expired"
  | "error"
  | "unconfigured";

interface TurnstileWidgetProps {
  onTokenChange: (token: string | null) => void;
  resetKey?: number;
}

export default function TurnstileWidget({
  onTokenChange,
  resetKey = 0,
}: TurnstileWidgetProps) {
  const siteKey = process.env.NEXT_PUBLIC_TURNSTILE_SITE_KEY;
  const containerRef = useRef<HTMLDivElement | null>(null);
  const widgetIdRef = useRef<string | null>(null);
  const onTokenChangeRef = useRef(onTokenChange);

  const [widgetState, setWidgetState] = useState<TurnstileWidgetState>(
    siteKey ? "loading" : "unconfigured"
  );
  const [errorCode, setErrorCode] = useState<string | null>(null);

  useEffect(() => {
    onTokenChangeRef.current = onTokenChange;
  }, [onTokenChange]);

  useEffect(() => {
    if (!siteKey) {
      onTokenChangeRef.current(null);
      return;
    }

    let cancelled = false;

    loadTurnstileScript()
      .then((turnstile) => {
        if (cancelled || !containerRef.current) return;

        setWidgetState("ready");
        setErrorCode(null);

        const id = turnstile.render(containerRef.current, {
          sitekey: siteKey,
          theme: "dark",
          callback: (token: string) => {
            if (cancelled) return;
            setErrorCode(null);
            setWidgetState("verified");
            onTokenChangeRef.current(token);
          },
          "expired-callback": () => {
            if (cancelled) return;
            setWidgetState("expired");
            onTokenChangeRef.current(null);
          },
          "error-callback": (code?: string) => {
            if (cancelled) return;
            setErrorCode(code ?? null);
            setWidgetState("error");
            onTokenChangeRef.current(null);
          },
        });

        widgetIdRef.current = id;
      })
      .catch(() => {
        if (!cancelled) {
          setErrorCode(null);
          setWidgetState("error");
          onTokenChangeRef.current(null);
        }
      });

    return () => {
      cancelled = true;
      if (widgetIdRef.current && window.turnstile) {
        try {
          window.turnstile.remove(widgetIdRef.current);
        } catch {
          // Ignore cleanup errors if DOM already unmounted
        }
        widgetIdRef.current = null;
      }
    };
  }, [siteKey]);

  useEffect(() => {
    if (resetKey > 0 && widgetIdRef.current && window.turnstile) {
      try {
        window.turnstile.reset(widgetIdRef.current);
        onTokenChangeRef.current(null);
        // Reset status asynchronously via microtask to avoid sync setState warning
        Promise.resolve().then(() => {
          setErrorCode(null);
          setWidgetState("ready");
        });
      } catch {
        // Ignore reset failure
      }
    }
  }, [resetKey]);

  const badge = {
    loading: {
      text: "Loading challenge...",
      className: "text-slate-400",
      icon: LoaderCircle,
      spin: true,
    },
    ready: {
      text: "Awaiting verification",
      className: "text-yellow-400",
      icon: Lock,
      spin: false,
    },
    verified: {
      text: "Human verified",
      className: "text-green-400",
      icon: ShieldCheck,
      spin: false,
    },
    expired: {
      text: "Token expired — please re-verify",
      className: "text-yellow-400",
      icon: ShieldAlert,
      spin: false,
    },
    error: {
      text: errorCode
        ? `Challenge error (${errorCode})`
        : "Challenge error — risk penalty applies",
      className: "text-red-400",
      icon: ShieldAlert,
      spin: false,
    },
    unconfigured: {
      text: "Site key not configured",
      className: "text-slate-400",
      icon: Lock,
      spin: false,
    },
  }[widgetState];

  const BadgeIcon = badge.icon;

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
          Human Verification (Turnstile)
        </span>
        <span className={`flex items-center gap-1.5 text-xs font-medium ${badge.className}`}>
          <BadgeIcon
            size={14}
            className={badge.spin ? "animate-spin" : undefined}
          />
          {badge.text}
        </span>
      </div>

      {siteKey ? (
        <>
          <div ref={containerRef} className="min-h-[65px] overflow-x-auto" />
          {widgetState === "error" && errorCode === "600010" && (
            <p className="mt-2 text-xs text-amber-300/90">
              Turnstile returned error 600010: verify that{" "}
              <code className="text-amber-200">NEXT_PUBLIC_TURNSTILE_SITE_KEY</code>{" "}
              is valid and that <code className="text-amber-200">localhost</code>{" "}
              is added to the widget&apos;s allowed hostnames in Cloudflare.
            </p>
          )}
        </>
      ) : (
        <p className="text-xs text-slate-500">
          Set NEXT_PUBLIC_TURNSTILE_SITE_KEY to enable Cloudflare Turnstile.
        </p>
      )}
    </div>
  );
}
