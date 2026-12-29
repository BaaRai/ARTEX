import type { MetadataRoute } from "next";

// Required by `output: "export"`: metadata routes must be explicitly static.
export const dynamic = "force-static";

// PWA manifest. Static export emits this as /manifest.webmanifest and Next adds
// <link rel="manifest"> on every page. Installation still requires HTTPS (the
// tailnet deployment is plain HTTP until a certificate is put in front of it).
export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "ARTEX — Autonomous Penetration Testing Console",
    short_name: "ARTEX",
    description: "Console for the LLM-driven autonomous penetration testing system",
    start_url: "/function/tasks/",
    display: "standalone",
    background_color: "#ffffff",
    theme_color: "#ffffff",
    icons: [
      { src: "/icons/icon-192.png", sizes: "192x192", type: "image/png" },
      { src: "/icons/icon-512.png", sizes: "512x512", type: "image/png" },
    ],
  };
}
