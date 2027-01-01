import { describe, expect, it } from "vitest";

import { decide, hasSessionCookie, isProtectedPath } from "@/lib/proxy-rules";

describe("proxy rules (preliminary guard only)", () => {
  it("treats private areas as protected", () => {
    expect(isProtectedPath("/diary")).toBe(true);
    expect(isProtectedPath("/diary/abc")).toBe(true);
    expect(isProtectedPath("/admin/users")).toBe(true);
    expect(isProtectedPath("/login")).toBe(false);
  });

  it("redirects anonymous visitors away from private pages", () => {
    const decision = decide("/diary/new", false);
    expect(decision).toEqual({ action: "redirect", to: "/login?next=%2Fdiary%2Fnew" });
  });

  it("does not treat a session cookie as proof of a valid session on auth pages", () => {
    expect(decide("/login", true)).toEqual({ action: "next" });
    expect(decide("/register", true)).toEqual({ action: "next" });
  });

  it("does not block public pages", () => {
    expect(decide("/", false)).toEqual({ action: "next" });
    expect(decide("/privacy", false)).toEqual({ action: "next" });
  });

  it("detects the session cookie whatever its prefix", () => {
    expect(hasSessionCookie({ getAll: () => [{ name: "better-auth.session_token" }] })).toBe(true);
    expect(hasSessionCookie({ getAll: () => [{ name: "__Secure-better-auth.session_token" }] })).toBe(true);
    expect(hasSessionCookie({ getAll: () => [{ name: "betweenus-theme" }] })).toBe(false);
  });
});
