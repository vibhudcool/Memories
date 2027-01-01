import { describe, expect, it } from "vitest";

import { resolveAuthIpOptions } from "@/lib/auth-ip";

describe("authentication client IP configuration", () => {
  it("does not trust a client-supplied forwarding header by default", () => {
    expect(resolveAuthIpOptions({})).toEqual({ ipAddressHeaders: [] });
  });

  it("uses Vercel's overwritten client IP header", () => {
    expect(resolveAuthIpOptions({ VERCEL: "1" })).toEqual({ ipAddressHeaders: ["x-real-ip"] });
  });

  it("uses only explicitly configured trusted proxy hops", () => {
    expect(resolveAuthIpOptions({ TRUSTED_PROXY_CIDRS: "192.0.2.10, 10.0.0.0/24" })).toEqual({
      ipAddressHeaders: ["x-forwarded-for"],
      trustedProxies: ["192.0.2.10", "10.0.0.0/24"],
    });
  });

  it("fails closed when a proxy setting is invalid", () => {
    expect(resolveAuthIpOptions({ TRUSTED_PROXY_CIDRS: "not-an-ip" })).toEqual({ ipAddressHeaders: [] });
  });
});
