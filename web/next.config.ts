import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import type { NextConfig } from "next";

const staticUi =
  (process.env.APADANA_STATIC_UI || "").trim() === "1" ||
  (process.env.NEXT_PUBLIC_APADANA_STATIC_UI || "").trim() === "1";


function panelVersion(): string {
  try {
    return readFileSync(resolve(__dirname, "..", "VERSION"), "utf8").trim();
  } catch {
    return "";
  }
}

const apiOrigin = process.env.APADANA_API_ORIGIN ?? "http://127.0.0.1:8000";

const withBundleAnalyzer =
  process.env.ANALYZE === "true"
    ? // eslint-disable-next-line @typescript-eslint/no-require-imports
      require("@next/bundle-analyzer")({ enabled: true })
    : (config: NextConfig) => config;

const nextConfig: NextConfig = {
  ...(process.env.APADANA_BUILD_COMMIT && /^[0-9a-f]{40}$/.test(process.env.APADANA_BUILD_COMMIT)
    ? { generateBuildId: async () => process.env.APADANA_BUILD_COMMIT! }
    : {}),
  env: {
    NEXT_PUBLIC_APADANA_STATIC_UI: staticUi ? "1" : "",
    NEXT_PUBLIC_APADANA_VERSION: panelVersion(),
    NEXT_PUBLIC_APADANA_BACKEND: "go",
  },
  output: staticUi ? "export" : "standalone",
  reactStrictMode: true,
  typescript: { tsconfigPath: "tsconfig.product.json" },
  images: staticUi
    ? { unoptimized: true }
    : { formats: ["image/avif", "image/webp"] },
  ...(staticUi ? { trailingSlash: true } : {}),
  ...(!staticUi
    ? {
        async rewrites() {
          return [
            {
              source: "/api/v1/:path*",
              destination: `${apiOrigin}/api/v1/:path*`,
            },
          ];
        },
      }
    : {}),
};

export default withBundleAnalyzer(nextConfig);
