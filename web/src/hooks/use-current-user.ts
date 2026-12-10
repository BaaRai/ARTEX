"use client";

import * as React from "react";

import { api } from "@/lib/api";
import type { CurrentUser } from "@/lib/auth";
import type { UserRole } from "@/lib/types";

export interface CurrentUserContextValue {
  user: CurrentUser;
  role: UserRole;
  isAdmin: boolean;
  loading: boolean;
}

// Default to lowest privilege until GET /api/auth/me resolves so a readonly or
// newly demoted user never flashes admin-only controls or fires admin fetches.
const INITIAL_USER: CurrentUser = {
  id: 0,
  name: "",
  username: "",
  email: "",
  avatar: "",
  role: "readonly",
};

const DEFAULT_VALUE: CurrentUserContextValue = {
  user: INITIAL_USER,
  role: "readonly",
  isAdmin: false,
  loading: true,
};

const CurrentUserContext = React.createContext<CurrentUserContextValue>(DEFAULT_VALUE);

export function CurrentUserProvider({ children }: { readonly children: React.ReactNode }) {
  const [user, setUser] = React.useState<CurrentUser>(INITIAL_USER);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let live = true;
    api
      .me()
      .then((me) => {
        if (!live) return;
        const role: UserRole = me.role === "admin" ? "admin" : "readonly";
        const username = typeof me.username === "string" ? me.username : "";
        setUser({
          id: typeof me.id === "number" ? me.id : 0,
          name: username,
          username,
          email: "",
          avatar: "",
          role,
        });
      })
      .catch(() => {
        // Fail closed: keep lowest privilege. (401 is handled by apiFetch -> clearSession.)
      })
      .finally(() => {
        if (live) setLoading(false);
      });
    return () => {
      live = false;
    };
  }, []);

  const value = React.useMemo<CurrentUserContextValue>(
    () => ({
      user,
      role: user.role,
      isAdmin: user.role === "admin",
      loading,
    }),
    [user, loading],
  );

  return React.createElement(CurrentUserContext.Provider, { value }, children);
}

export function useCurrentUser(): CurrentUserContextValue {
  return React.useContext(CurrentUserContext);
}

export function useIsAdmin(): boolean {
  return React.useContext(CurrentUserContext).isAdmin;
}
