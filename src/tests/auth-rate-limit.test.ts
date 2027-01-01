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
  vi.resetModules();
});

describe("authentication rate limiting", () => {
  it("does not let forged forwarding addresses bypass the sign-in limit", async () => {
    resetRuntime();
    vi.resetModules();
    const { getAuth } = await import("@/lib/auth");
    const auth = await getAuth();
    const origin = "http://localhost:3000";
    const statuses: number[] = [];

    for (let index = 0; index < 10; index += 1) {
      const response = await auth.handler(
        new Request(`${origin}/api/auth/sign-in/email`, {
          method: "POST",
          headers: {
            origin,
            "content-type": "application/json",
            "x-forwarded-for": `203.0.113.${index + 1}`,
          },
          body: JSON.stringify({
            email: `missing-${index}@example.invalid`,
            password: "Wrong-password-123",
          }),
        }),
      );
      statuses.push(response.status);
      await response.text();
    }

    expect(statuses).toEqual([401, 401, 401, 401, 401, 401, 401, 401, 429, 429]);
  });
});
