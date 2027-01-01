import { getAuth } from "@/lib/auth";
import { prepareAuthRequest } from "@/lib/auth-request";

async function handler(request: Request) {
  const prepared = await prepareAuthRequest(request);
  if (prepared instanceof Response) return prepared;
  const auth = await getAuth();
  return auth.handler(prepared);
}

// Better Auth uses more than GET/POST for session and account operations.
// Forward the complete set supported by its Next.js handler instead of
// returning Next's 405 for a valid auth endpoint.
export {
  handler as GET,
  handler as POST,
  handler as PUT,
  handler as PATCH,
  handler as DELETE,
};
