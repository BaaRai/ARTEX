"use client";

import { toast } from "sonner";

import { t } from "@/i18n";

export function setLocalStorageValue(key: string, value: string) {
  try {
    window.localStorage.setItem(key, value);
  } catch (error) {
    if (process.env.NODE_ENV !== "production") {
      console.error("[localStorage] Failed to write value:", error);
    }
    // Surface the failure (quota/private mode) instead of only logging in
    // dev; a stable id keeps repeated writes from stacking toasts.
    toast.error(
      t("Failed to save to local storage: {error}", {
        error: error instanceof Error ? error.message : String(error),
      }),
      { id: "local-storage-write" },
    );
  }
}

export function getLocalStorageValue(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

export function removeLocalStorageValue(key: string) {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // Storage unavailable (private mode, blocked site data): nothing to remove.
  }
}
