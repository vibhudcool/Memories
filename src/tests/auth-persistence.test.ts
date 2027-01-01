import fs from "node:fs";
import path from "node:path";

import { describe, expect, it, vi } from "vitest";

vi.mock("@/lib/mail", () => ({
  isMailConfigured: () => false,
  sendPasswordResetEmail: vi.fn(),
  sendTwoFactorEmail: vi.fn(),
  sendVerificationEmail: vi.fn(),
}));

import { getAuth } from "@/lib/auth";
import { COLLECTIONS, repo } from "@/lib/db";
import { flushLocalDatabase, getLocalDatabase } from "@/lib/db/local-store";
import { getUserById } from "@/services/profiles.service";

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

describe("local authentication persistence", () => {
  it("reloads Better Auth users and sessions from the JSON store", async () => {
    resetRuntime();
    const email = `persistence-${crypto.randomUUID()}@example.invalid`;
    const password = `Persistence-pass-${crypto.randomUUID()}-9`;
    const auth = await getAuth();
    const signUp = await auth.handler(
      request("sign-up/email", { name: "Persistence Test", email, password }),
    );
    expect(signUp.status).toBe(200);
    const cookie = sessionCookie(signUp);
    flushLocalDatabase();

    const dataFile = path.join(process.env.LOCAL_DB_DIR as string, "between-us.json");
    const saved = JSON.parse(fs.readFileSync(dataFile, "utf8")) as Record<string, unknown[]>;
    expect(saved.user).toHaveLength(1);
    expect(saved.session).toHaveLength(1);
    expect(saved.account).toHaveLength(1);

    // Simulate a fresh server process: discard both the in-memory database and
    // the cached Better Auth instance, then load the same on-disk snapshot.
    resetRuntime();
    const reloadedAuth = await getAuth();
    const session = await reloadedAuth.api.getSession({ headers: new Headers({ cookie }) });
    expect(session?.user.email).toBe(email);
    expect(await getUserById(session!.user.id)).not.toBeNull();
    expect(getLocalDatabase().user).toHaveLength(1);
  });

  it("rejects a fresh session when the account is suspended", async () => {
    resetRuntime();
    const email = `suspended-${crypto.randomUUID()}@example.invalid`;
    const password = `Suspended-pass-${crypto.randomUUID()}-9`;
    const auth = await getAuth();
    const signUp = await auth.handler(
      request("sign-up/email", { name: "Suspended Test", email, password }),
    );
    expect(signUp.status).toBe(200);
    const payload = (await signUp.json()) as { user: { id: string } };
    await repo(COLLECTIONS.user).updateOne({ id: payload.user.id }, { $set: { suspended: true } });

    const signIn = await auth.handler(request("sign-in/email", { email, password }));
    expect(signIn.status).toBe(403);
    expect((await signIn.json()).code).toBe("ACCOUNT_SUSPENDED");
  });
});
