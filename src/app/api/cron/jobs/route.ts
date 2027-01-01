import { jsonError, jsonOk } from "@/lib/http";
import { runScheduledJobs } from "@/services/notifications.service";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

/**
 * Hourly job runner (Vercel Cron or any scheduler).
 *
 * Require CRON_SECRET in every environment: development previews are public
 * too, and an unauthenticated cron trigger can send email or unlock content.
 *   Authorization: Bearer $CRON_SECRET   (or ?secret=…)
 */
export async function GET(request: Request) {
  const secret = process.env.CRON_SECRET?.trim();
  if (!secret) return jsonError("CRON_SECRET is not configured", 503);

  const header = request.headers.get("authorization") ?? "";
  const token = header.replace(/^Bearer\s+/i, "") || new URL(request.url).searchParams.get("secret") || "";
  if (!token || token !== secret) return jsonError("Unauthorised", 401);

  const result = await runScheduledJobs();
  return jsonOk(result);
}
