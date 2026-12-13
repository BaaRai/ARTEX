// The session token itself is never stored in web-accessible storage: login
// responses carry it only for API clients, and the browser session rides the
// server's HttpOnly `artex_session` cookie, which this code cannot read.
// What remains here is the credential-free `artex_token=1` marker cookie the
// Next.js route guard (src/proxy.ts) and the layout/login pages use as an
// "is logged in" hint. It holds no credential and the API never accepts it.
const MARKER_KEY = "artex_token";
const COOKIE_MAX_AGE = 7 * 24 * 60 * 60; // 7 days (seconds), matching the server session

export interface CurrentUser {
  id: string;
  name: string;
  username: string;
  email: string;
  avatar: string;
  role: string;
}

// clearMarkerCookie expires the route-guard marker cookie with the same
// attributes setToken uses, so every path that ends a session leaves no
// marker behind. The HttpOnly session cookie itself can only be cleared by
// the server (logout / change-password responses expire it).
function clearMarkerCookie(): void {
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${MARKER_KEY}=; path=/; max-age=0; SameSite=Lax${secure}`;
}

function dropLegacyToken(): void {
  // Releases before the cookie migration kept the session token in
  // localStorage under this key; remove any leftover so no stale credential
  // lingers in script-readable storage.
  localStorage.removeItem(MARKER_KEY);
}

function hasMarkerCookie(): boolean {
  return document.cookie.split(";").some((part) => part.trim().startsWith(`${MARKER_KEY}=`));
}

// clearSession ends the session after the API answered 401: it drops the
// marker cookie (and any legacy stored token) and sends the browser to /login.
export function clearSession(): void {
  if (typeof window === "undefined") return;
  dropLegacyToken();
  clearMarkerCookie();
  window.location.href = "/login";
}

export const auth = {
  // getToken is kept for the UI gates (main layout, login page): it reports
  // only whether the credential-free marker cookie says a login happened —
  // the value returned is NOT a session credential and must never be sent
  // to the API. API calls authenticate with the HttpOnly session cookie.
  getToken(): string | null {
    if (typeof window === "undefined") return null;
    // Mock demo: no real login; return a marker so the route guard allows going straight into the main UI.
    if (process.env.NEXT_PUBLIC_MOCK === "1") return "mock-demo";
    return hasMarkerCookie() ? "1" : null;
  },

  // setToken records a completed login/init by (re)writing the marker
  // cookie only. The token argument, kept for call-site compatibility, is
  // deliberately ignored: the session already arrived as the server's
  // HttpOnly cookie and is never persisted here.
  setToken(_token?: string): void {
    dropLegacyToken();
    const secure = window.location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${MARKER_KEY}=1; path=/; max-age=${COOKIE_MAX_AGE}; SameSite=Lax${secure}`;
  },

  clearToken(): void {
    dropLegacyToken();
    clearMarkerCookie();
  },

  // The session cookie is HttpOnly, so the JWT payload is no longer readable
  // here. Display only: with a marker present we know a session exists, and
  // the console's account is ARTEX unless a future endpoint reports the user.
  getCurrentUser(): CurrentUser | null {
    if (!this.getToken()) return null;
    return { id: "1", name: "ARTEX", username: "ARTEX", email: "", avatar: "", role: "operator" };
  },
};
