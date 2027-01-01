import { describe, expect, it, vi } from "vitest";

vi.mock("@/lib/mail", () => ({
  isMailConfigured: () => false,
  sendPasswordResetEmail: vi.fn(),
  sendTwoFactorEmail: vi.fn(),
  sendVerificationEmail: vi.fn(),
}));

import { getAuth } from "@/lib/auth";
import { getUserById } from "@/services/profiles.service";

const origin = "http://localhost:3000";

function request(path: string, body?: unknown, cookie?: string): Request {
  const headers = new Headers({ origin });
  if (body !== undefined) headers.set("content-type", "application/json");
  if (cookie) headers.set("cookie", cookie);

  return new Request(`${origin}/api/auth/${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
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

describe("authentication flow", () => {
  it("rejects bad credentials and preserves a valid session through login and logout", async () => {
    const auth = await getAuth();
    const unique = crypto.randomUUID();
    const email = `auth-test-${unique}@example.invalid`;
    const password = `A-valid-test-password-${unique}-9`;

    const signUp = await auth.handler(
      request("sign-up/email", { name: "Authentication Test", email, password }),
    );
    expect(signUp.status).toBe(200);

    const anotherSignUp = await auth.handler(
      request("sign-up/email", {
        name: "Another Authentication Test",
        email: `auth-test-${crypto.randomUUID()}@example.invalid`,
        password,
      }),
    );
    expect(anotherSignUp.status).toBe(200);

    const duplicateSignUp = await auth.handler(
      request("sign-up/email", { name: "Authentication Test", email, password }),
    );
    expect(duplicateSignUp.status).toBe(422);
    expect((await duplicateSignUp.json()).code).toBe("USER_ALREADY_EXISTS_USE_ANOTHER_EMAIL");

    const anonymousSession = await auth.handler(request("get-session"));
    expect(await anonymousSession.json()).toBeNull();
    const invalidSession = await auth.api.getSession({
      headers: new Headers({ cookie: "better-auth.session_token=invalid" }),
    });
    expect(invalidSession).toBeNull();

    const invalidSignIn = await auth.handler(
      request("sign-in/email", { email, password: `${password}-wrong` }),
    );
    expect(invalidSignIn.ok).toBe(false);

    const signIn = await auth.handler(request("sign-in/email", { email, password }));
    expect(signIn.status).toBe(200);
    const cookie = sessionCookie(signIn);

    const session = await auth.api.getSession({ headers: new Headers({ cookie }) });
    expect(session?.user.email).toBe(email);
    expect(await getUserById(session!.user.id)).not.toBeNull();

    const signOut = await auth.handler(request("sign-out", {}, cookie));
    expect(signOut.status).toBe(200);

    const endedSession = await auth.api.getSession({ headers: new Headers({ cookie }) });
    expect(endedSession).toBeNull();
  });
});
