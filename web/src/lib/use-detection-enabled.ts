"use client";

import * as React from "react";

import { api } from "@/lib/api";

// Detections ship switched off (ARTEX_DETECTION). The UI shows nothing of the feature while the server says "off" or
// does not know the status route (a server without the detection engine): `false` hides, `null` is "not known yet"
// and also hides. One request per page load, shared by every component that asks.
let cached: { at: number; value: boolean } | null = null;
let inflight: Promise<boolean> | null = null;
const TTL_MS = 30_000;

function fetchEnabled(): Promise<boolean> {
  if (cached && Date.now() - cached.at < TTL_MS) return Promise.resolve(cached.value);
  inflight ??= api
    .detectionStatus()
    .then((s) => s.mode === "on")
    .catch(() => false)
    .then((value) => {
      cached = { at: Date.now(), value };
      inflight = null;
      return value;
    });
  return inflight;
}

export function useDetectionEnabled(): boolean | null {
  const [enabled, setEnabled] = React.useState<boolean | null>(cached?.value ?? null);
  React.useEffect(() => {
    let disposed = false;
    void fetchEnabled().then((v) => {
      if (!disposed) setEnabled(v);
    });
    return () => {
      disposed = true;
    };
  }, []);
  return enabled;
}
