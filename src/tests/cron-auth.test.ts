import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("@/services/notifications.service", () => ({
  runScheduledJobs: vi.fn(),
}));

import { GET } from "@/app/api/cron/jobs/route";
import { runScheduledJobs } from "@/services/notifications.service";

const request = () => new Request("http://localhost:3000/api/cron/jobs");

beforeEach(() => {
  vi.stubEnv("CRON_SECRET", "cron-test-secret");
  vi.mocked(runScheduledJobs).mockReset();
  vi.mocked(runScheduledJobs).mockResolvedValue({} as never);
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("cron route authentication", () => {
  it("fails closed when no secret is configured", async () => {
    vi.stubEnv("CRON_SECRET", "");
    const response = await GET(request());
    expect(response.status).toBe(503);
    expect(runScheduledJobs).not.toHaveBeenCalled();
  });

  it("rejects an invalid bearer token", async () => {
    const response = await GET(
      new Request("http://localhost:3000/api/cron/jobs", {
        headers: { authorization: "Bearer wrong-secret" },
      }),
    );
    expect(response.status).toBe(401);
    expect(runScheduledJobs).not.toHaveBeenCalled();
  });

  it("runs only with the configured bearer token", async () => {
    const response = await GET(
      new Request("http://localhost:3000/api/cron/jobs", {
        headers: { authorization: "Bearer cron-test-secret" },
      }),
    );
    expect(response.status).toBe(200);
    expect(runScheduledJobs).toHaveBeenCalledOnce();
  });
});
