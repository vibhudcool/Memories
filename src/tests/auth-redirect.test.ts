import { describe, expect, it } from "vitest";

import { safeAuthRedirect } from "@/lib/auth-redirect";

describe("safe authentication redirects", () => {
  it("preserves local destinations and their query strings", () => {
    expect(safeAuthRedirect("/diary/new?draft=1")).toBe("/diary/new?draft=1");
    expect(safeAuthRedirect(null)).toBe("/dashboard");
  });

  it.each([
    "https://evil.example/phishing",
    "//evil.example/phishing",
    "/\\evil.example/phishing",
    "/%2f%2fevil.example/phishing",
    "javascript:alert(1)",
    "dashboard",
  ])("rejects unsafe destination %s", (destination) => {
    expect(safeAuthRedirect(destination)).toBe("/dashboard");
  });
});
