const DEFAULT_AUTH_REDIRECT = "/dashboard";
const REDIRECT_BASE = "https://between-us.invalid";

/**
 * Accept only same-origin, root-relative destinations after authentication.
 * Query parameters supplied to /login must never become an open redirect.
 */
export function safeAuthRedirect(value: string | null | undefined, fallback = DEFAULT_AUTH_REDIRECT): string {
  if (!value) return fallback;
  if (
    !value.startsWith("/") ||
    value.startsWith("//") ||
    value.includes("\\") ||
    /[\u0000-\u001f\u007f]/.test(value) ||
    /%(2f|5c)/i.test(value)
  ) {
    return fallback;
  }

  try {
    const target = new URL(value, REDIRECT_BASE);
    if (target.origin !== REDIRECT_BASE) return fallback;
    return `${target.pathname}${target.search}${target.hash}`;
  } catch {
    return fallback;
  }
}
