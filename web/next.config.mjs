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
 * Parse an optional fixed build ID from `NEXT_BUILD_ID`.
 * By default Next.js puts a random ID in every page, so two builds of one source
 * tree differ. A packager can set this to a value that changes with the source, such
 * as the version or commit. The ID is part of asset URLs, so only letters, digits,
 * `.`, `_` and `-` are accepted; an empty or invalid value returns `undefined`.
 *
 * @param {string | undefined} raw
 * @returns {string | undefined}
 */
export function parseBuildId(raw) {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim();
  return /^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$/.test(trimmed) ? trimmed : undefined;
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
  // Reproducible builds can fix the build ID via `NEXT_BUILD_ID`.
  const buildId = parseBuildId(env.NEXT_BUILD_ID);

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
    ...(buildId !== undefined ? { generateBuildId: () => buildId } : {}),
    ...modeConfig,
  };
}

/** @type {import("next").NextConfig} */
const nextConfig = createNextConfig();

export default nextConfig;
