import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/mail", () => ({
  isMailConfigured: () => false,
  sendPasswordResetEmail: vi.fn(),
  sendTwoFactorEmail: vi.fn(),
  sendVerificationEmail: vi.fn(),
}));

const origin = "http://localhost:3000";

function request(pathname: string, body: unknown): Request {
  return new Request(`${origin}/api/auth/${pathname}`, {
    method: "POST",
    headers: { origin, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

function sessionCookie(response: Response): string {
  const cookie = response.headers
    .getSetCookie()
    .find((entry) => /(?:__Secure-)?better-auth\.session_token=/.test(entry));
  const pair = cookie?.split(";", 1)[0];
  if (!pair) throw new Error("Authentication response did not set a session cookie");
  return pair;
}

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

describe("password reset session security", () => {
  it("revokes the old session and accepts only the new password", async () => {
    resetRuntime();
    vi.resetModules();
    const { getAuth } = await import("@/lib/auth");
    const auth = await getAuth();
    const email = `reset-${crypto.randomUUID()}@example.invalid`;
    const oldPassword = `Old-password-${crypto.randomUUID()}-9`;
    const newPassword = `New-password-${crypto.randomUUID()}-9`;

    const signUp = await auth.handler(
      request("sign-up/email", { name: "Reset Test", email, password: oldPassword }),
    );
    expect(signUp.status).toBe(200);
    const oldCookie = sessionCookie(signUp);

    const resetRequest = await auth.handler(
      request("request-password-reset", { email, redirectTo: "/reset-password" }),
    );
    expect(resetRequest.status).toBe(200);
    const { getLocalDatabase } = await import("@/lib/db/local-store");
    const reset = getLocalDatabase().verification.find((entry) =>
      entry.identifier?.startsWith("reset-password:"),
    );
    expect(reset).toBeDefined();
    const token = String(reset!.identifier).replace("reset-password:", "");

    const resetResponse = await auth.handler(request("reset-password", { token, newPassword }));
    expect(resetResponse.status).toBe(200);

    const revokedSessionResponse = await auth.handler(
      new Request(`${origin}/api/auth/get-session`, {
        headers: { origin, cookie: oldCookie },
      }),
    );
    expect(revokedSessionResponse.status).toBe(200);
    expect(await revokedSessionResponse.json()).toBeNull();

    const oldPasswordLogin = await auth.handler(request("sign-in/email", { email, password: oldPassword }));
    expect(oldPasswordLogin.status).toBe(401);
    const newPasswordLogin = await auth.handler(request("sign-in/email", { email, password: newPassword }));
    expect(newPasswordLogin.status).toBe(200);
  });
});
