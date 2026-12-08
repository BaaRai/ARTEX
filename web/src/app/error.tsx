"use client";

import { useEffect, useState } from "react";

import Link from "next/link";

import { Button } from "@/components/ui/button";
import { t } from "@/i18n";

// Root error boundary: a route crash shows ARTEX's own face instead of the
// browser's page. Mirrors not-found.tsx (client-only render, prerender-safe).
export default function Error({
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  if (!mounted) return <div className="h-dvh" />;
  return (
    <div className="flex h-dvh flex-col items-center justify-center space-y-2 text-center">
      <h1 className="font-semibold text-2xl">{t("This page could not be loaded.")}</h1>
      <p className="text-muted-foreground">
        {t("The page hit an unexpected error. Reload to try again, or go back.")}
      </p>
      <div className="flex gap-2 pt-2">
        <Button onClick={() => reset()}>{t("Reload")}</Button>
        <Link prefetch={false} href="/function/tasks">
          <Button variant="outline">{t("Go back home")}</Button>
        </Link>
      </div>
    </div>
  );
}