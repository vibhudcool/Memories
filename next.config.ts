import type { NextConfig } from "next";

// Next.js blocks cross-origin development resources by default. Arena previews
// need this exact host so the client bundle and React hydration can load. Do
// not use a wildcard: this is a development-server origin check, not an auth
// trust policy.
const sandboxDevOrigin = process.env.E2B_SANDBOX_ID
  ? `${process.env.PORT ?? "3000"}-${process.env.E2B_SANDBOX_ID}.e2b.app`
  : undefined;
const allowedDevOrigins = [sandboxDevOrigin, process.env.VERCEL_URL].filter(
  (origin): origin is string => Boolean(origin),
);

const nextConfig: NextConfig = {
  reactStrictMode: true,
  allowedDevOrigins,
  serverExternalPackages: ["mongoose", "web-push", "better-auth"],
  images: {
    remotePatterns: [
      { protocol: "https", hostname: "res.cloudinary.com" },
      { protocol: "https", hostname: "lh3.googleusercontent.com" },
      { protocol: "https", hostname: "images.unsplash.com" },
    ],
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Permissions-Policy", value: "camera=(self), microphone=(self), geolocation=()" },
        ],
      },
      {
        source: "/sw.js",
        headers: [{ key: "Cache-Control", value: "no-cache, no-store, must-revalidate" }],
      },
    ];
  },
};

export default nextConfig;
