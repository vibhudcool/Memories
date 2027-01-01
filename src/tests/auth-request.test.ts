import { afterEach, describe, expect, it, vi } from "vitest";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetModules();
});

describe("auth request origin normalization", () => {
  it("uses an allowed HTTPS browser origin instead of the internal HTTP URL", async () => {
    vi.stubEnv("NEXT_PUBLIC_APP_URL", "");
    vi.stubEnv("BETTER_AUTH_URL", "");
    vi.stubEnv("VERCEL_URL", "");
    vi.stubEnv("E2B_SANDBOX_ID", "sandbox-test");
    const { normalizeAuthRequest } = await import("@/lib/request-url");
    const request = new Request("http://localhost:3000/api/auth/sign-up/email", {
      method: "POST",
      headers: {
        host: "localhost:3000",
        origin: "https://3000-sandbox-test.e2b.app",
        "content-type": "application/json",
      },
      body: JSON.stringify({ email: "person@example.invalid" }),
    });

    const normalized = normalizeAuthRequest(request);
    expect(normalized.url).toBe("https://3000-sandbox-test.e2b.app/api/auth/sign-up/email");
    expect(normalized.headers.get("host")).toBe("3000-sandbox-test.e2b.app");
    expect(await normalized.text()).toBe(JSON.stringify({ email: "person@example.invalid" }));
  });

  it("does not turn an arbitrary Host header into a public auth URL", async () => {
    vi.stubEnv("NEXT_PUBLIC_APP_URL", "");
    vi.stubEnv("BETTER_AUTH_URL", "");
    vi.stubEnv("VERCEL_URL", "");
    const { normalizeAuthRequest } = await import("@/lib/request-url");
    const request = new Request("http://localhost:3000/api/auth/get-session", {
      headers: { host: "evil.example" },
    });

    expect(normalizeAuthRequest(request)).toBe(request);
  });

  it("rejects mismatched hosts and malformed authorities", async () => {
    vi.stubEnv("NEXT_PUBLIC_APP_URL", "");
    vi.stubEnv("BETTER_AUTH_URL", "");
    vi.stubEnv("VERCEL_URL", "");
    vi.stubEnv("E2B_SANDBOX_ID", "sandbox-test");
    const { isAllowedRequestHost, resolveRequestOrigin } = await import("@/lib/request-url");

    expect(isAllowedRequestHost("localhost:99999")).toBe(false);
    expect(
      resolveRequestOrigin(
        new Headers({ host: "3000-sandbox-test.e2b.app", origin: "http://localhost:3000" }),
      ),
    ).toEqual({ ok: false });
    expect(
      resolveRequestOrigin(
        new Headers({
          host: "localhost:3000",
          origin: "https://evil.example",
          "x-forwarded-host": "3000-sandbox-test.e2b.app",
          "x-forwarded-proto": "http",
        }),
      ),
    ).toEqual({ ok: false });
    expect(
      resolveRequestOrigin(
        new Headers({
          host: "localhost:3000",
          origin: "https://3000-other-sandbox.e2b.app",
          "x-forwarded-host": "3000-sandbox-test.e2b.app",
          "x-forwarded-proto": "http",
        }),
      ),
    ).toEqual({ ok: false });
  });
});
