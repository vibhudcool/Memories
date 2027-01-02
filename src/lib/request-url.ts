import { headers } from "next/headers";

export const DEFAULT_APP_URL = "http://localhost:3000";

// Loopback ports are useful during development. Hosted preview hosts are
// deliberately not wildcards: another Vercel project or sandbox must never
// become a trusted origin for this application.
const LOCAL_HOST_PATTERNS = ["localhost", "127.0.0.1", "localhost:*", "127.0.0.1:*"] as const;
const VERCEL_HOST_ENV_KEYS = ["VERCEL_URL", "VERCEL_PROJECT_PRODUCTION_URL", "VERCEL_BRANCH_URL"] as const;

export function getConfiguredAppUrl(env: Partial<NodeJS.ProcessEnv> = process.env): string {
  const vercelUrl = env.VERCEL_URL?.trim();
  return (
    env.NEXT_PUBLIC_APP_URL?.trim() ||
    env.BETTER_AUTH_URL?.trim() ||
    (vercelUrl ? `https://${vercelUrl}` : "")
  );
}

/** Exact origins explicitly configured for authentication. No wildcard is
 * inferred from a deployment platform. */
export function getConfiguredAppOrigins(env: Partial<NodeJS.ProcessEnv> = process.env): string[] {
  const origins = new Set<string>();
  const vercelUrl = env.VERCEL_URL?.trim();
  for (const value of [env.NEXT_PUBLIC_APP_URL, env.BETTER_AUTH_URL, vercelUrl ? `https://${vercelUrl}` : ""]) {
    if (!value?.trim()) continue;
    try {
      const parsed = new URL(value.trim());
      if (parsed.protocol === "http:" || parsed.protocol === "https:") origins.add(parsed.origin);
    } catch {
      // The canonical base URL is validated by Better Auth during startup.
    }
  }
  return [...origins];
}

function matchesRequestHost(host: string, pattern: string): boolean {
  const normalizedHost = host.toLowerCase();
  const normalizedPattern = pattern.toLowerCase();
  if (!normalizedPattern.includes("*")) return normalizedHost === normalizedPattern;
  const expression = normalizedPattern
    .split("*")
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${expression}$`).test(normalizedHost);
}

function normalizedConfiguredHost(value: string | undefined): string | null {
  const trimmed = value?.trim();
  if (!trimmed) return null;
  try {
    if (trimmed.includes("://")) return new URL(trimmed).host.toLowerCase();
    return trimmed.toLowerCase();
  } catch {
    return trimmed.toLowerCase();
  }
}

function isSandboxPreviewHost(host: string, env: Partial<NodeJS.ProcessEnv>): boolean {
  const sandboxId = env.E2B_SANDBOX_ID?.trim();
  if (!sandboxId || !/^[a-zA-Z0-9_-]+$/.test(sandboxId)) return false;
  // Arena preview hosts are <port>-<sandbox-id>.e2b.app. Restrict the port
  // to digits so this is not a general wildcard for other e2b.app tenants.
  const match = /^\d{1,5}-([a-zA-Z0-9_-]+)\.e2b\.app$/i.exec(host);
  return match?.[1].toLowerCase() === sandboxId.toLowerCase();
}

export function isAllowedRequestHost(host: string, env: Partial<NodeJS.ProcessEnv> = process.env): boolean {
  // Reject authorities with paths, credentials, whitespace, or control
  // characters before using them to construct an email/OAuth URL.
  if (!/^(?:[a-zA-Z0-9.-]+(?::\d{1,5})?|\[[0-9a-fA-F:]+\](?::\d{1,5})?)$/.test(host)) return false;
  try {
    // URL parsing also rejects out-of-range ports before they reach a URL
    // constructor in origin resolution.
    new URL(`http://${host}`);
  } catch {
    return false;
  }
  const normalizedHost = host.toLowerCase();
  if (LOCAL_HOST_PATTERNS.some((pattern) => matchesRequestHost(normalizedHost, pattern))) return true;

  const configuredHosts = [
    normalizedConfiguredHost(env.NEXT_PUBLIC_APP_URL),
    normalizedConfiguredHost(env.BETTER_AUTH_URL),
    ...VERCEL_HOST_ENV_KEYS.map((key) => normalizedConfiguredHost(env[key])),
  ].filter((value): value is string => Boolean(value));
  if (configuredHosts.includes(normalizedHost)) return true;
  return isSandboxPreviewHost(normalizedHost, env);
}

export function isLoopbackRequestHost(host: string): boolean {
  const hostname = host.replace(/:\d+$/, "").replace(/^\[|\]$/g, "").toLowerCase();
  return hostname === "localhost" || hostname.endsWith(".localhost") || hostname === "::1" || hostname.startsWith("127.");
}

/**
 * Return whether an origin belongs to the exact preview deployment for this
 * process. Configured production hosts are handled separately by
 * getConfiguredAppOrigins; this must not become a platform-wide wildcard.
 */
export function isCurrentPreviewOrigin(origin: string, env: Partial<NodeJS.ProcessEnv> = process.env): boolean {
  try {
    const parsed = new URL(origin);
    if (
      parsed.protocol !== "https:" ||
      parsed.username ||
      parsed.password ||
      parsed.pathname !== "/" ||
      parsed.search ||
      parsed.hash ||
      isLoopbackRequestHost(parsed.host)
    ) {
      return false;
    }
    if (isSandboxPreviewHost(parsed.host, env)) return true;
    const host = parsed.host.toLowerCase();
    return VERCEL_HOST_ENV_KEYS.some((key) => normalizedConfiguredHost(env[key]) === host);
  } catch {
    return false;
  }
}

function parseOriginHeader(value: string | null, env: Partial<NodeJS.ProcessEnv>): URL | null | false {
  if (!value) return null;
  if (value === "null") return false;
  try {
    const parsed = new URL(value);
    if (
      (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
      parsed.pathname !== "/" ||
      parsed.search ||
      parsed.hash ||
      !isAllowedRequestHost(parsed.host, env)
    ) {
      return false;
    }
    return parsed;
  } catch {
    return false;
  }
}

function parseRefererHeader(value: string | null, env: Partial<NodeJS.ProcessEnv>): URL | null | false {
  if (!value) return null;
  try {
    const parsed = new URL(value);
    if (
      (parsed.protocol !== "https:" && parsed.protocol !== "http:") ||
      parsed.username ||
      parsed.password ||
      !isAllowedRequestHost(parsed.host, env)
    ) {
      return false;
    }
    return parsed;
  } catch {
    return false;
  }
}

export type RequestOriginResolution = { ok: true; origin: string } | { ok: false };

/**
 * Resolve the public origin for a request without letting an arbitrary Origin
 * or Host header choose another tenant's URL. Forwarded/Host metadata identifies
 * the request; Origin is used as a fallback only when the server sees a
 * loopback/internal host (as can happen behind a preview proxy).
 */
export function resolveRequestOrigin(
  requestHeaders: Headers,
  env: Partial<NodeJS.ProcessEnv> = process.env,
): RequestOriginResolution {
  const originHeader = requestHeaders.get("origin");
  const origin = parseOriginHeader(originHeader, env);
  if (origin === false) return { ok: false };
  // Better Auth falls back to Referer when Origin is absent. Validate that
  // fallback too, while allowing its normal path/query components.
  const referer = originHeader ? null : parseRefererHeader(requestHeaders.get("referer"), env);
  if (referer === false) return { ok: false };
  const browserOrigin = origin || referer;

  const forwardedHost = requestHeaders.get("x-forwarded-host");
  const hostHeader = requestHeaders.get("host");
  const forwardedIsLoopback = forwardedHost ? isLoopbackRequestHost(forwardedHost) : false;
  // Next itself can add loopback forwarded headers. Prefer a non-loopback
  // forwarded host, but do not let Next's internal loopback value override an
  // allowed browser Origin.
  const host = forwardedHost && !forwardedIsLoopback ? forwardedHost : hostHeader || forwardedHost;
  const forwardedProtocol = requestHeaders.get("x-forwarded-proto");
  if (forwardedProtocol && forwardedProtocol !== "http" && forwardedProtocol !== "https") return { ok: false };

  if (forwardedHost && !forwardedIsLoopback) {
    if (!isAllowedRequestHost(forwardedHost, env)) return { ok: false };
    const protocol = forwardedProtocol || "https";
    const resolvedUrl = new URL(`${protocol}://${forwardedHost}`);
    const resolved = resolvedUrl.origin;
    if (browserOrigin && browserOrigin.origin !== resolved) {
      // A TLS-terminating proxy can forward the public host with an internal
      // HTTP protocol. Only use the browser's HTTPS origin when its host is
      // exactly the already-allowlisted forwarded host; never trust a
      // different origin or a wildcard.
      const isTlsTermination =
        protocol === "http" &&
        browserOrigin.protocol === "https:" &&
        browserOrigin.host === resolvedUrl.host;
      if (!isTlsTermination) return { ok: false };
      return { ok: true, origin: browserOrigin.origin };
    }
    return { ok: true, origin: resolved };
  }

  if (host && !isLoopbackRequestHost(host)) {
    if (!isAllowedRequestHost(host, env)) return { ok: false };
    const resolved = new URL(`https://${host}`).origin;
    if (browserOrigin && browserOrigin.origin !== resolved) return { ok: false };
    return { ok: true, origin: resolved };
  }

  // Next may see an internal loopback URL behind a proxy. In that case an
  // allowed browser Origin is the public metadata; it is still restricted to
  // the exact configured/current-platform hosts above.
  if (browserOrigin) return { ok: true, origin: browserOrigin.origin };
  if (host) {
    if (!isAllowedRequestHost(host, env)) return { ok: false };
    return { ok: true, origin: new URL(`http://${host}`).origin };
  }
  return { ok: false };
}

/** Resolve absolute URLs for application emails outside Better Auth. */
export function getPublicOriginFromHeaders(
  requestHeaders: Headers,
  env: Partial<NodeJS.ProcessEnv> = process.env,
): string | null {
  const resolution = resolveRequestOrigin(requestHeaders, env);
  return resolution.ok ? resolution.origin : null;
}

export async function getRequestAppUrl(): Promise<string> {
  const configured = getConfiguredAppUrl();
  if (configured) return configured;
  try {
    return getPublicOriginFromHeaders(await headers()) ?? DEFAULT_APP_URL;
  } catch {
    // Scripts and tests do not have a Next.js request scope.
    return DEFAULT_APP_URL;
  }
}

/**
 * Next.js can receive a request through a proxy whose internal URL is
 * http://localhost while the browser origin is an HTTPS preview hostname.
 * Normalize only after applying the exact host allowlist. Better Auth then
 * derives its per-request base URL and trusted origin from this safe URL.
 */
export function normalizeAuthRequest(request: Request, canonicalAppUrl = getConfiguredAppUrl()): Request {
  if (canonicalAppUrl) return request;
  const resolution = resolveRequestOrigin(request.headers);
  if (!resolution.ok) return request;
  const current = new URL(request.url);
  const target = new URL(`${resolution.origin}${current.pathname}${current.search}`);
  const normalized = new Request(target, request);
  normalized.headers.set("host", target.host);
  // Keep proxy metadata consistent with the validated public URL. Better
  // Auth may optionally trust forwarded headers; stale internal values must
  // not make it derive a different origin after normalization.
  normalized.headers.set("x-forwarded-host", target.host);
  normalized.headers.set("x-forwarded-proto", target.protocol === "https:" ? "https" : "http");
  return normalized;
}
