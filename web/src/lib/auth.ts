const TOKEN_KEY = "artex_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 days (seconds)

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

export const auth = {
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    // SECURITY (F-1): the session token now lives in an HttpOnly cookie set by
    // the login/change-password responses, so it is NOT readable by page
    // scripts. We no longer read or write it in localStorage. http() omits the
    // Authorization header — the browser attaches the HttpOnly cookie, and
    // requireAuth accepts it. Mock demo still returns a fake token.
    if (process.env.NEXT_PUBLIC_MOCK === "1") return "mock-demo";
    return null;
  },

  setToken(_token: string): void {
    // The server sets the HttpOnly session cookie in the login response, so
    // there is nothing sensitive to persist here. We only record a valueless
    // marker for the route guard; the token itself is never in JS storage.
    document.cookie = `artex_authed=1; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax`;
  },

  clearToken(): void {
    // Drop the marker locally and ask the server to clear the HttpOnly session
    // cookie (JS cannot delete an HttpOnly cookie it cannot see).
    localStorage.removeItem(TOKEN_KEY);
    document.cookie = `artex_authed=; path=/; max-age=0`;
    void fetch("/api/auth/logout", { method: "POST", credentials: "same-origin" }).catch(() => {});
  },

  // Parse the current user from the JWT payload's sub field; display only, no signature verification.
  getCurrentUser(): CurrentUser | null {
    const token = this.getToken();
    if (!token) return null;
    try {
      const parts = token.split(".");
      if (parts.length !== 3) return null;
      // base64url → base64
      const payload = JSON.parse(atob(parts[1].replace(/-/g, "+").replace(/_/g, "/")));
      const username: string = payload.sub ?? "ARTEX";
      return { id: "1", name: username, username, email: "", avatar: "", role: "operator" };
    } catch {
      return null;
    }
  },
};
