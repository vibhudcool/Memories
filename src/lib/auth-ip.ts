import { isIP } from "node:net";

export type AuthIpOptions = {
  ipAddressHeaders: string[];
  trustedProxies?: string[];
};

function isValidProxy(value: string): boolean {
  const parts = value.split("/");
  if (parts.length > 2) return false;
  const family = isIP(parts[0]);
  if (!family) return false;
  if (parts.length === 1) return true;
  if (!/^\d+$/.test(parts[1])) return false;
  const prefix = Number(parts[1]);
  return prefix >= 0 && prefix <= (family === 4 ? 32 : 128);
}

function trustedProxies(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry && isValidProxy(entry));
}

/**
 * Better Auth cannot see the socket address from a Next.js Request. Never
 * trust a client-supplied X-Forwarded-For by default: on Vercel use the
 * platform-overwritten X-Real-IP, or configure the exact proxy CIDRs/header
 * for another deployment. With no trustworthy source, an empty header list
 * makes Better Auth use its shared no-trusted-ip bucket instead of letting
 * callers rotate forged addresses around the limiter.
 */
export function resolveAuthIpOptions(env: Partial<NodeJS.ProcessEnv> = process.env): AuthIpOptions {
  const configuredProxies = (env.TRUSTED_PROXY_CIDRS ?? "").trim();
  const proxies = trustedProxies(configuredProxies);
  if (proxies.length) return { ipAddressHeaders: ["x-forwarded-for"], trustedProxies: proxies };
  // An invalid non-empty proxy setting must not silently re-enable XFF trust.
  if (configuredProxies) return { ipAddressHeaders: [] };

  const configuredHeader = env.AUTH_IP_HEADER?.trim();
  if (configuredHeader && !/[\s,]/.test(configuredHeader)) {
    return { ipAddressHeaders: [configuredHeader] };
  }

  if (env.VERCEL === "1" || env.VERCEL_URL) return { ipAddressHeaders: ["x-real-ip"] };
  return { ipAddressHeaders: [] };
}
