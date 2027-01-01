"use client";

import { twoFactorClient } from "better-auth/client/plugins";
import { createAuthClient } from "better-auth/react";

export const authClient = createAuthClient({
  // Keep auth requests on the origin serving the page. In particular, an
  // Arena/Vercel preview must not send them to a production or localhost URL.
  // NEXT_PUBLIC_AUTH_URL remains available as an explicit override.
  baseURL: process.env.NEXT_PUBLIC_AUTH_URL,
  fetchOptions: { credentials: "include" },
  plugins: [twoFactorClient()],
});

export type AuthClientError = { message?: string; status?: number };
