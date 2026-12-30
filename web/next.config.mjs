import { fileURLToPath } from "node:url";

const MIN_BUILD_CPUS = 1;
const MAX_BUILD_CPUS = 64;

/**
 * Parse an optional build worker ceiling from `NEXT_BUILD_CPUS`.
 * Accepts base-10 integers in `1..64`; empty, invalid, or out-of-range values
 * return `undefined` so Next.js uses its built-in worker count.
 *
 * @param {string | undefined} raw
 * @returns {number | undefined}
 */
export function parseBuildCpus(raw) {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return undefined;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < MIN_BUILD_CPUS || parsed > MAX_BUILD_CPUS) {
    return undefined;
  }
  return parsed;
}

/**
 * Build the Next.js configuration for the given environment.
 *
 * @param {Record<string, string | undefined>} [env]
 * @returns {import("next").NextConfig}
 */
export function createNextConfig(env = process.env) {
  // Static export: `NEXT_EXPORT=1 next build` produces a pure static directory at web/out,
  // ready to drop into an nginx web root. Dev (next dev) leaves the variable unset, keeping the /api reverse proxy and hot reload.
  const isExport = env.NEXT_EXPORT === "1";
  // Vercel demo: the whole site runs on mock, no backend, no /api reverse proxy needed.
  const isMock = env.NEXT_PUBLIC_MOCK === "1";
  // Constrained-RAM hosts can cap static generation workers via `NEXT_BUILD_CPUS=1`.
  const buildCpus = parseBuildCpus(env.NEXT_BUILD_CPUS);

  /** @type {import("next").NextConfig} */
  let modeConfig;
  if (isExport) {
    modeConfig = {
      // Pure static export: no Node runtime; images unoptimized; each route emits <route>/index.html.
      output: "export",
      images: { unoptimized: true },
      trailingSlash: true,
    };
  } else if (isMock) {
    modeConfig = {
      // Vercel mock demo: no backend, no /api reverse proxy needed.
      images: { unoptimized: true },
    };
  } else {
    modeConfig = {
      // Dev: reverse-proxy /api/* to the Go backend (default :8787, override with AUTOPENTEST_API).
      async rewrites() {
        const backend = env.AUTOPENTEST_API ?? "http://localhost:8787";
        return [{ source: "/api/:path*", destination: `${backend}/api/:path*` }];
      },
    };
  }

  return {
    // Prevent a parent directory's lockfile from affecting root inference and asset path generation.
    turbopack: { root: fileURLToPath(new URL(".", import.meta.url)) },
    reactCompiler: true,
    // Allow accessing dev resources (HMR) from LAN IPs; add or remove as needed.
    // In dev, allow any IPv4 origin to access /_next/* and HMR (unaffected by LAN IP changes).
    // Note: Next forbids a bare "*" for security; use segmented wildcards — "*.*.*.*" matches any IPv4.
    allowedDevOrigins: ["*.*.*.*"],
    compiler: {
      removeConsole: env.NODE_ENV === "production",
    },
    ...(buildCpus !== undefined ? { experimental: { cpus: buildCpus } } : {}),
    ...modeConfig,
  };
}

/** @type {import("next").NextConfig} */
const nextConfig = createNextConfig();

export default nextConfig;
