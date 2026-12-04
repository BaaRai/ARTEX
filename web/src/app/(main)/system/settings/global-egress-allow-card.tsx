"use client";

import * as React from "react";

import { GlobeIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// splitLines turns the textarea content into a trimmed, de-duplicated list, one
// entry per line (commas and whitespace also separate). Mirrors the backend's
// parseEgressAllowList so what the operator sees is what the sandbox gets.
function splitLines(text: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of text.split(/[\n\r,;\s]+/)) {
    const e = raw.trim().toLowerCase().replace(/^\*\./, "").replace(/^\./, "");
    if (e && !seen.has(e)) {
      seen.add(e);
      out.push(e);
    }
  }
  return out;
}

type Reading = { state: "loading" } | { state: "ready" } | { state: "error"; message: string };

// GlobalEgressAllowCard edits the global egress allowlist: domains/CIDRs every
// task's sandbox may always reach (dev/doc/tooling sources), merged into each
// task's egress policy on top of its own scope. It does NOT widen what a task
// may test — only which hosts the sandbox may connect to.
export function GlobalEgressAllowCard() {
  const [reading, setReading] = React.useState<Reading>({ state: "loading" });
  const [text, setText] = React.useState("");
  const [saving, setSaving] = React.useState(false);

  const load = React.useCallback(async () => {
    setReading({ state: "loading" });
    try {
      const s = await api.settings();
      setText((s.global_egress_allow ?? []).join("\n"));
      setReading({ state: "ready" });
    } catch (error) {
      setReading({ state: "error", message: error instanceof Error ? error.message : String(error) });
    }
  }, []);
  React.useEffect(() => {
    void load();
  }, [load]);

  const save = () => {
    const list = splitLines(text);
    setSaving(true);
    api
      .setSettings({ global_egress_allow: list })
      .then((s) => {
        setText((s.global_egress_allow ?? []).join("\n"));
        toast.success(
          list.length
            ? t("Saved global egress allowlist ({count} entries)", { count: list.length })
            : t("Cleared global egress allowlist (no global allowance)"),
        );
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };

  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <GlobeIcon className="size-4" />
          {t("Global egress allowlist")}
        </CardTitle>
        <CardDescription>
          {t(
            "Domains (and CIDRs/IPs) every task's sandbox may always reach, merged into each task's egress policy on top of its own scope. For dev/doc/tooling sources agents routinely need — GitHub, package registries, documentation sites, a DoH resolver, certificate transparency — which are not attack targets, so they need no per-task approval. This only governs which hosts the sandbox may connect to, not which hosts a task may test. One entry per line; a root domain covers its subdomains. Applies to the next sandbox exec. An empty list means no global allowance.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <Textarea
          aria-label={t("Global egress allowlist")}
          className="min-h-40 font-mono text-xs"
          spellCheck={false}
          placeholder={"github.com\npypi.org\ncrt.sh\n10.0.0.0/8"}
          value={text}
          disabled={reading.state === "loading" || saving}
          onChange={(e) => setText(e.target.value)}
        />
        {reading.state === "error" && (
          <p className="text-destructive text-xs" role="alert">
            {t("Failed to load settings: {error}", { error: reading.message })}
          </p>
        )}
        <div className="flex items-center justify-end gap-2">
          <Button variant="outline" size="sm" onClick={load} disabled={reading.state === "loading" || saving}>
            {t("Reset")}
          </Button>
          <Button size="sm" onClick={save} disabled={reading.state !== "ready" || saving}>
            {t("Save")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
