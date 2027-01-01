import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/mail", () => ({
  isMailConfigured: () => false,
  sendPasswordResetEmail: vi.fn(),
  sendTwoFactorEmail: vi.fn(),
  sendVerificationEmail: vi.fn(),
}));

function resetRuntime() {
  const store = globalThis as typeof globalThis & {
    __betweenUsAuth?: unknown;
    __betweenUsDb?: unknown;
    __betweenUsDirty?: boolean;
    __betweenUsTimer?: ReturnType<typeof setTimeout> | null;
  };
  if (store.__betweenUsTimer) clearTimeout(store.__betweenUsTimer);
  store.__betweenUsTimer = null;
  store.__betweenUsDb = undefined;
  store.__betweenUsDirty = false;
  delete store.__betweenUsAuth;
}

afterEach(() => {
  resetRuntime();
  vi.unstubAllEnvs();
  vi.resetModules();
});

describe("auth request origins", () => {
  it("trusts only the current sandbox and rejects another sandbox before auth handling", async () => {
    vi.stubEnv("NEXT_PUBLIC_APP_URL", "");
    vi.stubEnv("BETTER_AUTH_URL", "");
    vi.stubEnv("VERCEL_URL", "");
    vi.stubEnv("E2B_SANDBOX_ID", "sandbox-test");
    resetRuntime();
    vi.resetModules();
    const { POST } = await import("@/app/api/auth/[...all]/route");
    const currentOrigin = "https://3000-sandbox-test.e2b.app";
    const email = `origin-${crypto.randomUUID()}@example.invalid`;

    const signUp = await POST(
      new Request("http://localhost:3000/api/auth/sign-up/email", {
        method: "POST",
        headers: {
          host: "localhost:3000",
          origin: currentOrigin,
          "x-forwarded-host": "localhost:3000",
          "x-forwarded-proto": "http",
          "content-type": "application/json",
        },
        body: JSON.stringify({ name: "Origin Test", email, password: "Origin-password-123" }),
      }),
    );
    expect(signUp.status).toBe(200);

    const foreignSignUp = await POST(
      new Request("http://localhost:3000/api/auth/sign-up/email", {
        method: "POST",
        headers: {
          host: "localhost:3000",
          origin: "https://3000-other-sandbox.e2b.app",
          "content-type": "application/json",
        },
        body: JSON.stringify({
          name: "Foreign Origin Test",
          email: `foreign-${crypto.randomUUID()}@example.invalid`,
          password: "Origin-password-123",
        }),
      }),
    );
    expect(foreignSignUp.status).toBe(403);
    expect(await foreignSignUp.json()).toMatchObject({ code: "INVALID_ORIGIN" });
  });

  it("rejects a foreign Vercel origin instead of trusting the wildcard", async () => {
    vi.stubEnv("NEXT_PUBLIC_APP_URL", "");
    vi.stubEnv("BETTER_AUTH_URL", "");
    vi.stubEnv("VERCEL_URL", "");
    vi.stubEnv("E2B_SANDBOX_ID", "sandbox-test");
    const { prepareAuthRequest } = await import("@/lib/auth-request");
    const prepared = await prepareAuthRequest(
      new Request("http://localhost:3000/api/auth/sign-in/email", {
        method: "POST",
        headers: { host: "localhost:3000", origin: "https://attacker.vercel.app" },
        body: JSON.stringify({}),
      }),
    );
    expect(prepared).toBeInstanceOf(Response);
    expect((prepared as Response).status).toBe(403);
  });

  it("rejects foreign Origin and Referer values with a canonical URL", async () => {
    vi.stubEnv("NEXT_PUBLIC_APP_URL", "http://localhost:3000");
    vi.stubEnv("BETTER_AUTH_URL", "");
    vi.stubEnv("VERCEL_URL", "");
    const { prepareAuthRequest } = await import("@/lib/auth-request");

    const headerCases: Record<string, string>[] = [
      { origin: "https://evil.example" },
      { referer: "https://evil.example/login" },
    ];
    for (const headers of headerCases) {
      const prepared = await prepareAuthRequest(
        new Request("http://localhost:3000/api/auth/sign-in/email", {
          method: "POST",
          headers: { ...headers, "content-type": "application/json" },
          body: JSON.stringify({}),
        }),
      );
      expect(prepared).toBeInstanceOf(Response);
      expect((prepared as Response).status).toBe(403);
    }
  });
});
