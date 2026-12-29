import { t } from "@/i18n";
import { clearSession } from "@/lib/auth";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  return localStorage.getItem("artex_token");
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

export class ForbiddenError extends ApiError {
  constructor(message: string) {
    super(message, 403);
    this.name = "ForbiddenError";
  }
}

export async function errorMessage(r: Response, fallback: string): Promise<string> {
  try {
    const payload = (await r.json()) as { error?: unknown };
    if (typeof payload.error === "string" && payload.error.trim()) return payload.error.trim();
  } catch {
    // Keep the fallback.
  }
  return fallback;
}

export async function apiFetch(path: string, init?: RequestInit): Promise<Response> {
  const token = getToken();

  // Normalize all supported HeadersInit formats before merging.
  const headers = new Headers(token ? { Authorization: `Bearer ${token}` } : undefined);

  new Headers(init?.headers).forEach((value, name) => {
    headers.set(name, value);
  });

  const r = await fetch(`/api${path}`, {
    ...init,
    credentials: "same-origin",
    redirect: "error",
    headers,
  });

  if (r.status === 401) {
    if (path === "/auth/login") {
      throw new ApiError(await errorMessage(r, t("Unauthorized")), 401);
    }

    if (getToken() === token) clearSession();
    throw new ApiError(t("Unauthorized"), r.status);
  }

  if (r.status === 403) {
    throw new ForbiddenError(await errorMessage(r, `${init?.method ?? "GET"} ${path}: ${r.status}`));
  }

  return r;
}

const SIGN_OUT_TIMEOUT_MS = 5000;

export async function signOut(): Promise<void> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), SIGN_OUT_TIMEOUT_MS);

  try {
    await apiFetch("/auth/logout", { method: "POST", signal: ctl.signal });
  } catch {
    // Ignored, see above.
  } finally {
    clearTimeout(timer);
  }
}
