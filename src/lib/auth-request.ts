import {
  getConfiguredAppOrigins,
  getConfiguredAppUrl,
  isAllowedRequestHost,
  isCurrentPreviewOrigin,
  normalizeAuthRequest,
  resolveRequestOrigin,
} from "@/lib/request-url";

const CHANGE_PASSWORD_PATH = "/api/auth/change-password";

function invalidOriginResponse(): Response {
  return new Response(JSON.stringify({ code: "INVALID_ORIGIN", message: "Invalid origin" }), {
    status: 403,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

function hasOriginMetadata(request: Request): boolean {
  return ["host", "origin", "referer", "x-forwarded-host", "x-forwarded-proto"].some((name) =>
    request.headers.has(name),
  );
}

/**
 * Apply authentication policies that must not depend on client input.
 *
 * Better Auth makes session revocation optional for /change-password. This
 * app treats a credential change as a security event, so always revoke the
 * other sessions and let Better Auth issue a fresh session for the caller.
 *
 * A request is either a normalized Request or a 403 Response. The route must
 * return that Response instead of passing an invalid request to Better Auth;
 * otherwise its internal loopback URL could become a trusted fallback origin.
 */
export async function prepareAuthRequest(request: Request): Promise<Request | Response> {
  const configuredAppUrl = getConfiguredAppUrl();
  if (!resolveRequestOrigin(request.headers).ok) {
    // Direct handler callers and tests may not provide Host/Origin headers.
    // In that case only the request URL's own exact host is safe to use.
    if (hasOriginMetadata(request)) return invalidOriginResponse();
    try {
      if (!isAllowedRequestHost(new URL(request.url).host)) return invalidOriginResponse();
    } catch {
      return invalidOriginResponse();
    }
  }

  // Better Auth intentionally permits some cookie-less server-to-server
  // requests without an origin check. At this route boundary, however, any
  // supplied browser origin must still be an exact configured origin or the
  // exact current non-loopback preview. Never accept another sandbox or a
  // wildcard as a substitute for the canonical application URL.
  const browserOrigin = request.headers.get("origin") || request.headers.get("referer");
  if (configuredAppUrl && browserOrigin) {
    try {
      const candidate = new URL(browserOrigin);
      const isExactConfiguredOrigin = getConfiguredAppOrigins().includes(candidate.origin);
      if (!isExactConfiguredOrigin && !isCurrentPreviewOrigin(candidate.origin)) {
        return invalidOriginResponse();
      }
    } catch {
      return invalidOriginResponse();
    }
  }

  const normalized = normalizeAuthRequest(request);
  const pathname = new URL(normalized.url).pathname.replace(/\/$/, "");
  if (normalized.method !== "POST" || pathname !== CHANGE_PASSWORD_PATH) return normalized;

  let body: unknown;
  try {
    body = await normalized.clone().json();
  } catch {
    // Leave malformed requests for Better Auth's normal validation/error path.
    return normalized;
  }
  if (!body || typeof body !== "object" || Array.isArray(body)) return normalized;

  const headers = new Headers(normalized.headers);
  headers.set("content-type", "application/json");
  // The serialized body can have a different length; never forward a stale
  // Content-Length header from the original request.
  headers.delete("content-length");

  return new Request(normalized.url, {
    method: normalized.method,
    headers,
    body: JSON.stringify({ ...body, revokeOtherSessions: true }),
    signal: normalized.signal,
  });
}
