---
name: js-bundle-surface-audit
description: "Invoke this skill to statically inspect publicly served JavaScript, TypeScript, SPA bundles, chunks, and exposed source maps on an authorized web application to map hidden routes, API schemas, feature flags, and client-side configuration leaks."
---

# Client-Side JS Bundle and Source Map Surface Audit

Use this skill during authorized web application investigations to perform read-only static analysis on browser-delivered JavaScript/TypeScript bundles, manifest files, and source maps. Modern SPAs (React, Next.js, Vue, Svelte, Angular) frequently reveal their full route graph, API contracts, and client configuration directly inside shipped assets.

## Boundaries

- **Read-only static analysis:** Fetch only assets normally served to the browser (HTML entrypoints, `<script>` bundles, Vite/Webpack/Next.js manifests, and `.js.map` files if exposed). Do not brute-force arbitrary private files or test discovered third-party credentials against external services.
- **Distinguish public keys from real secrets:** Client-side identifiers (Firebase public web config, Stripe publishable keys `pk_live_`, Google Maps restricted keys, Sentry DSNs) are expected in browsers unless misconfigured. Flag them as secrets **only** if they are private/server-side credentials or have overly permissive privileges verified strictly within scope.

## Investigation workflow

### 1. Asset and manifest collection
- Capture the entrypoint HTML and enumerate all `<script src=...>`, `<link rel="modulepreload">`, Vite `manifest.json`, Next.js `_buildManifest.js` / `_ssgManifest.js`, and service worker scripts.
- Check whether `.js.map` source maps are publicly accessible for production bundles (note exposed production source maps as a defense-in-depth finding if they disclose internal source or comments).

### 2. Route and API endpoint extraction
- Parse downloaded bundles locally (using Python/ripgrep/AST tools inside the workspace) to extract:
  - Client-side router paths (`/admin/*`, `/internal/*`, `/settings/*`, `/billing/*`).
  - REST API base URLs, versioned paths (`/api/v1/...`, `/api/v2/...`), HTTP methods, and expected JSON body/query keys.
  - GraphQL operation names, queries, mutations, and WebSocket channels.
  - Role or permission strings checked in frontend guards (e.g., `isAdmin`, `role === 'owner'`, `canExport`) to build a server-side authorization verification list.

### 3. Configuration, environment, and secret hygiene check
- Search bundles for `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, internal hostnames (`*.internal`, `*.local`, staging/dev API URLs), hardcoded bearer tokens, webhook URLs, and debug/feature flags.
- Identify third-party integrations (analytics, storage buckets, payment SDKs, auth providers) and record exact bucket names or OAuth client IDs for configuration review.

### 4. Client-side vs server-side trust boundary inventory
- Catalog validations, pricing calculations, step-order checks, or role gates implemented in JavaScript so subsequent authorized audits (`auth-session-boundary-audit` or `codeaudit`) verify that identical controls are enforced server-side.

## Expected output artifacts

1. **Extracted Route & API Inventory:** Deduplicated list of frontend routes, API endpoints, parameters, and WebSocket/GraphQL operations with bundle file and line/offset references.
2. **Configuration & Exposure Findings:** Source map status, internal/staging URLs leaked, and any confirmed private credential exposures (redacted in reports).
3. **Trust-Boundary Verification List:** Frontend role/feature guards requiring server-side enforcement checks.
