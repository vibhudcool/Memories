import { randomBytes, randomUUID } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

import { APIError, betterAuth } from "better-auth";
import { mongodbAdapter } from "better-auth/adapters/mongodb";
import { memoryAdapter } from "better-auth/adapters/memory";
import { nextCookies } from "better-auth/next-js";
import { twoFactor } from "better-auth/plugins";

import { resolveAuthIpOptions } from "@/lib/auth-ip";
import { getLocalDatabase, markLocalDirty, type LocalDatabase } from "@/lib/db/local-store";
import { getMongoDb, isMongoEnabled } from "@/lib/db/repo";
import { isMailConfigured, sendPasswordResetEmail, sendVerificationEmail } from "@/lib/mail";
import {
  DEFAULT_APP_URL,
  getConfiguredAppOrigins,
  getConfiguredAppUrl,
  isCurrentPreviewOrigin,
  resolveRequestOrigin,
} from "@/lib/request-url";
import { getUserById } from "@/services/profiles.service";

const configuredAppUrl = getConfiguredAppUrl();
const APP_URL = configuredAppUrl || DEFAULT_APP_URL;

// With no canonical URL, Better Auth derives the base URL and its trusted
// origin from each normalized request. This avoids making every Vercel or
// sandbox subdomain a trusted origin. Explicitly configured URLs remain exact
// additional origins.
const authBaseURL = configuredAppUrl || undefined;

function localAdapterDb() {
  const db = getLocalDatabase();
  for (const table of ["user", "session", "account", "verification", "twoFactor", "rateLimit"]) {
    if (!db[table]) db[table] = [];
  }
  return db;
}

type MemoryAdapterFactory = ReturnType<typeof memoryAdapter>;

const MEMORY_WRITE_METHODS = new Set([
  "create",
  "update",
  "updateMany",
  "delete",
  "deleteMany",
  "consumeOne",
  "incrementOne",
  "transaction",
]);

/**
 * Better Auth's memory adapter writes directly to the object supplied by the
 * caller. The application's JSON store is otherwise only marked dirty by its
 * own repository, so auth users and sessions would disappear on restart.
 * Wrap the adapter's write methods to use the same persistence mechanism.
 */
function persistentMemoryAdapter(db: LocalDatabase): MemoryAdapterFactory {
  const factory = memoryAdapter(db, {});
  return ((options: Parameters<MemoryAdapterFactory>[0]) => {
    const adapter = factory(options);
    return new Proxy(adapter, {
      get(target, property, receiver) {
        const value = Reflect.get(target, property, receiver) as unknown;
        if (typeof value === "function" && MEMORY_WRITE_METHODS.has(String(property))) {
          return async (...args: unknown[]) => {
            const result = await Reflect.apply(value, target, args);
            markLocalDirty();
            return result;
          };
        }
        return value;
      },
    });
  }) as MemoryAdapterFactory;
}

const globalForAuthSecret = globalThis as typeof globalThis & {
  __betweenUsDevelopmentAuthSecret?: string;
};

async function authSecret(): Promise<string> {
  const configured = process.env.BETTER_AUTH_SECRET?.trim();
  if (configured) return configured;
  if (process.env.NODE_ENV === "production") {
    throw new Error("BETTER_AUTH_SECRET is required in production. Generate one with `openssl rand -base64 32`.");
  }

  // Never use a public hard-coded development secret. Keep a random local
  // secret in the gitignored data directory so restarting the dev server does
  // not invalidate otherwise valid persisted sessions. If the filesystem is
  // read-only, fall back to a process-local random value.
  const dataDir = process.env.LOCAL_DB_DIR ?? path.join(process.cwd(), ".data");
  const secretFile = path.join(dataDir, "auth-secret");
  try {
    const existing = fs.readFileSync(secretFile, "utf8").trim();
    if (existing.length >= 32) return existing;
  } catch {
    // Generate a new local secret below.
  }

  const generated = randomBytes(32).toString("base64url");
  try {
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(secretFile, generated, { encoding: "utf8", mode: 0o600 });
    return generated;
  } catch {
    return (globalForAuthSecret.__betweenUsDevelopmentAuthSecret ??= generated);
  }
}

/**
 * Better Auth also checks Origin on requests that carry a session cookie.
 * Include the validated public origin for the current request in addition to
 * explicitly configured origins, so a production canonical URL does not make
 * an exact Arena/Vercel preview origin fail with INVALID_ORIGIN.
 */
async function authTrustedOrigins(request?: Request): Promise<string[]> {
  const origins = new Set(getConfiguredAppOrigins());
  if (request) {
    try {
      const resolution = resolveRequestOrigin(request.headers);
      if (
        resolution.ok &&
        (!configuredAppUrl || isCurrentPreviewOrigin(resolution.origin) || getConfiguredAppOrigins().includes(resolution.origin))
      ) {
        origins.add(resolution.origin);
      }
    } catch {
      // Better Auth will perform its normal origin validation if request
      // metadata cannot be resolved safely.
    }
  }
  return [...origins];
}

async function createAuth() {
  const database = isMongoEnabled()
    ? mongodbAdapter(await getMongoDb())
    : persistentMemoryAdapter(localAdapterDb());
  // Arena previews are HTTPS even though the Next.js development server sees
  // an internal HTTP URL. Keep ordinary local HTTP development usable, but do
  // not issue insecure session cookies on a hosted sandbox preview.
  const sandboxPreview = Boolean(process.env.E2B_SANDBOX_ID && !configuredAppUrl);
  const secureCookies =
    APP_URL.startsWith("https://") || process.env.NODE_ENV === "production" || sandboxPreview;

  return betterAuth({
    appName: "Between Us",
    baseURL: authBaseURL,
    secret: await authSecret(),
    database,
    trustedOrigins: authTrustedOrigins,
    session: {
      expiresIn: 60 * 60 * 24 * 30,
      updateAge: 60 * 60 * 24,
      // This app has durable database sessions. A cookie cache can outlive a
      // revoked database session for several minutes, so authorization must
      // always re-read the server-side session instead.
      cookieCache: { enabled: false },
    },
    advanced: {
      database: {
        // Keep auth IDs and their foreign keys as strings in MongoDB and the
        // local store. The app's models and room membership use string IDs;
        // letting the Mongo adapter coerce them to ObjectId breaks lookups.
        generateId: () => randomUUID(),
      },
      ipAddress: resolveAuthIpOptions(),
      useSecureCookies: secureCookies,
      defaultCookieAttributes: {
        httpOnly: true,
        sameSite: "lax",
        secure: secureCookies,
      },
    },
    rateLimit: {
      enabled: true,
      // Keep limits consistent across serverless instances and restarts. The
      // test runner uses isolated memory storage so test files cannot share
      // counters through the development JSON file.
      storage: process.env.NODE_ENV === "test" ? "memory" : "database",
      window: 60,
      max: 60,
      customRules: {
        "/sign-in/email": { window: 60, max: 8 },
        "/sign-up/email": { window: 300, max: 6 },
        "/forget-password": { window: 300, max: 4 },
      },
    },
    emailAndPassword: {
      enabled: true,
      minPasswordLength: 8,
      // A password reset is a credential-recovery event, not just a password
      // change: invalidate every existing session before accepting the new one.
      revokeSessionsOnPasswordReset: true,
      // Verification is enforced where it matters: partner matching and
      // invitations only trust verified addresses. Signing in before verifying
      // keeps the first-run experience smooth; a banner nags until verified.
      requireEmailVerification: false,
      sendResetPassword: async ({ user, url }) => {
        await sendPasswordResetEmail({ to: user.email, name: user.name, url });
      },
    },
    emailVerification: {
      sendOnSignUp: true,
      autoSignInAfterVerification: true,
      expiresIn: 60 * 60 * 24,
      sendVerificationEmail: async ({ user, url }) => {
        await sendVerificationEmail({ to: user.email, name: user.name, url });
      },
    },
    socialProviders:
      process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET
        ? {
            google: {
              clientId: process.env.GOOGLE_CLIENT_ID,
              clientSecret: process.env.GOOGLE_CLIENT_SECRET,
              prompt: "select_account",
            },
          }
        : {},
    account: {
      accountLinking: { enabled: true, trustedProviders: ["google"] },
    },
    user: {
      additionalFields: {
        role: { type: "string", required: false, defaultValue: "user", input: false },
        suspended: { type: "boolean", required: false, defaultValue: false, input: false },
        suspendedReason: { type: "string", required: false, input: false },
      },
    },
    databaseHooks: {
      session: {
        create: {
          before: async (session) => {
            // Admin suspension revokes existing sessions. This hook also stops
            // a suspended user from creating a fresh session through any
            // Better Auth sign-in method (email, OAuth, or 2FA).
            const user = await getUserById(session.userId);
            if (user?.suspended) {
              throw APIError.from("FORBIDDEN", {
                code: "ACCOUNT_SUSPENDED",
                message: "This account is suspended. Please contact support.",
              });
            }
          },
        },
      },
    },
    plugins: [
      twoFactor({
        issuer: "Between Us",
        otpOptions: {
          async sendOTP({ user, otp }) {
            const { sendTwoFactorEmail } = await import("@/lib/mail");
            await sendTwoFactorEmail({ to: user.email, otp });
          },
        },
      }),
      // Must stay last: it forwards Set-Cookie headers from Server Actions.
      nextCookies(),
    ],
  });
}

type AuthInstance = Awaited<ReturnType<typeof createAuth>>;

const globalForAuth = globalThis as typeof globalThis & { __betweenUsAuth?: Promise<AuthInstance> };

export async function getAuth(): Promise<AuthInstance> {
  const authPromise = (globalForAuth.__betweenUsAuth ??= createAuth());
  try {
    return await authPromise;
  } catch (error) {
    if (globalForAuth.__betweenUsAuth === authPromise) delete globalForAuth.__betweenUsAuth;
    throw error;
  }
}

export const authConfigSummary = {
  appUrl: APP_URL,
  googleEnabled: Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET),
  mailEnabled: isMailConfigured(),
};
