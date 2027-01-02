"use client";

import type { ReactNode } from "react";
import * as React from "react";

import Link from "next/link";

import { ShieldCheck } from "lucide-react";

import { auth } from "@/lib/auth";

export default function SimpleLayout({ children }: Readonly<{ children: ReactNode }>) {
  const [authed, setAuthed] = React.useState(false);

  React.useEffect(() => {
    if (auth.getToken()) {
      setAuthed(true);
    } else {
      auth.clearToken();
      window.location.href = "/login";
    }
  }, []);

  if (!authed) return null;

  return (
    <div className="flex min-h-svh flex-col bg-muted/30">
      <header className="border-b bg-background">
        <div className="mx-auto flex h-14 w-full max-w-4xl items-center justify-between gap-3 px-4">
          <Link href="/simple" className="flex items-center gap-2 font-semibold">
            <span className="flex size-7 items-center justify-center rounded-lg bg-primary text-primary-foreground">
              <ShieldCheck className="size-4" />
            </span>
            <span>ARTEX</span>
            <span className="font-normal text-muted-foreground">Simple check</span>
          </Link>
          <Link
            href="/function/tasks"
            prefetch={false}
            className="text-muted-foreground text-sm transition hover:text-foreground"
          >
            Advanced console
          </Link>
        </div>
      </header>
      <main className="mx-auto w-full max-w-3xl flex-1 px-4 py-8 sm:py-10">{children}</main>
      <footer className="mx-auto w-full max-w-3xl px-4 pb-6 text-muted-foreground text-xs">
        Only check systems you own or have permission to test. Results are stored on this ARTEX server.
      </footer>
    </div>
  );
}
