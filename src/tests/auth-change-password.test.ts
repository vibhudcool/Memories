import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("@/lib/mail", () => ({
  isMailConfigured: () => false,
  sendPasswordResetEmail: vi.fn(),
  sendTwoFactorEmail: vi.fn(),
  sendVerificationEmail: vi.fn(),
}));

const origin = "http://localhost:3000";

function request(pathname: string, body: unknown, cookie?: string): Request {
  return new Request(`${origin}/api/auth/${pathname}`, {
    method: "POST",
    headers: { origin, "content-type": "application/json", ...(cookie ? { cookie } : {}) },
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

describe("password change session security", () => {
  it("revokes other sessions even when the client opts out", async () => {
    resetRuntime();
    vi.resetModules();
    const { POST } = await import("@/app/api/auth/[...all]/route");
    const email = `change-${crypto.randomUUID()}@example.invalid`;
    const oldPassword = `Old-password-${crypto.randomUUID()}-9`;
    const newPassword = `New-password-${crypto.randomUUID()}-9`;
    // Exercise the actual Next.js route so the server-side policy cannot be
    // bypassed or accidentally disconnected from the auth handler.
    const handle = (request: Request) => POST(request);

    const signUp = await handle(request("sign-up/email", { name: "Change Test", email, password: oldPassword }));
    expect(signUp.status).toBe(200);
    const currentCookie = sessionCookie(signUp);

    const secondSignIn = await handle(request("sign-in/email", { email, password: oldPassword }));
    expect(secondSignIn.status).toBe(200);
    const otherCookie = sessionCookie(secondSignIn);

    const change = await handle(
      request(
        "change-password",
        { currentPassword: oldPassword, newPassword, revokeOtherSessions: false },
        currentCookie,
      ),
    );
    expect(change.status).toBe(200);
    const replacementCookie = sessionCookie(change);

    const otherSession = await handle(
      new Request(`${origin}/api/auth/get-session`, { headers: { origin, cookie: otherCookie } }),
    );
    expect(otherSession.status).toBe(200);
    expect(await otherSession.json()).toBeNull();

    const originalSession = await handle(
      new Request(`${origin}/api/auth/get-session`, { headers: { origin, cookie: currentCookie } }),
    );
    expect(originalSession.status).toBe(200);
    expect(await originalSession.json()).toBeNull();

    const currentSession = await handle(
      new Request(`${origin}/api/auth/get-session`, { headers: { origin, cookie: replacementCookie } }),
    );
    expect(currentSession.status).toBe(200);
    expect((await currentSession.json()).user.email).toBe(email);

    const oldPasswordLogin = await handle(request("sign-in/email", { email, password: oldPassword }));
    expect(oldPasswordLogin.status).toBe(401);
    const newPasswordLogin = await handle(request("sign-in/email", { email, password: newPassword }));
    expect(newPasswordLogin.status).toBe(200);
  });
});
