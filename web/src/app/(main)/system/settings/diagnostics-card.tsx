"use client";

import * as React from "react";

import { RefreshCwIcon, StethoscopeIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardAction, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { DiagnosticsStatus, DiagnosticsView } from "@/lib/types";

// The server sends check ids and hint codes; both are translated here so an
// unknown value still renders as the raw string.
function checkTitle(id: string) {
  switch (id) {
    case "database":
      return t("Database");
    case "sandbox_mode":
      return t("Sandbox mode");
    case "sandbox_runner":
      return t("Sandbox runner");
    case "llm":
      return t("LLM provider");
    case "secret_key":
      return t("At-rest key");
    case "data_dir":
      return t("Data directory");
    case "egress_audit":
      return t("Egress audit");
    case "build":
      return t("Build");
    default:
      return id;
  }
}

function statusLabel(status: DiagnosticsStatus) {
  switch (status) {
    case "ok":
      return t("OK");
    case "warn":
      return t("Warning");
    case "error":
      return t("Error");
    default:
      return t("Skipped");
  }
}

const statusClass: Record<DiagnosticsStatus, string> = {
  ok: "bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
  warn: "bg-amber-500/10 text-amber-600 dark:text-amber-400",
  error: "bg-destructive/10 text-destructive",
  skip: "bg-secondary text-secondary-foreground",
};

function hintText(code: string) {
  switch (code) {
    case "configure_postgres":
      return t(
        "Set ARTEX_PG_DSN (or postgres in config.json) and check that PostgreSQL is running; see INSTALL.md → Troubleshooting.",
      );
    case "enable_sandbox":
      return t("Set ARTEX_SANDBOX=required to run agent commands in per-task worker containers.");
    case "configure_runner":
      return t("Set ARTEX_RUNNER_URL and ARTEX_RUNNER_TOKEN, then restart.");
    case "start_runner":
      return t("Start artex-runner (docker compose up -d artex-runner) and check ARTEX_RUNNER_URL from the panel.");
    case "fix_docker_socket":
      return t("Mount the Docker socket into artex-runner and check the runner user can access it.");
    case "check_kubernetes_api":
      return t("Check the runner's Kubernetes API access (service account, network policy) and restart artex-runner.");
    case "check_runner_token":
      return t("ARTEX_RUNNER_TOKEN must match the runner's token.");
    case "configure_llm":
      return t("System → LLM: add a profile and make it active (or set the LLM env), then start the task.");
    case "restore_secret_key":
      return t("Set ARTEX_SECRET_KEY or restore keys/secret.key; sealed columns cannot be read without it.");
    case "fix_data_dir_permissions":
      return t("Fix ownership and permissions of the data directory (mounted volume) and restart.");
    case "check_audit_mount":
      return t("If sandbox tasks already ran, check the egress-audit directory under the data volume.");
    case "remove_audit_conflict":
      return t("Remove the conflicting file at the egress-audit path.");
    default:
      return code;
  }
}

// DiagnosticsCard reports whether the pieces a task needs are in place; it
// renders nothing until the first response so the page does not flash alarms.
export function DiagnosticsCard() {
  const [view, setView] = React.useState<DiagnosticsView | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const latestRequest = React.useRef(0);

  const refresh = React.useCallback(async () => {
    const request = ++latestRequest.current;
    setLoading(true);
    try {
      const next = await api.diagnostics();
      if (!next || !Array.isArray(next.checks) || !next.build) {
        throw new Error(t("Invalid diagnostics response."));
      }
      if (request === latestRequest.current) {
        setView(next);
        setError(null);
      }
    } catch (e) {
      if (request === latestRequest.current) setError(e instanceof Error ? e.message : String(e));
    } finally {
      if (request === latestRequest.current) setLoading(false);
    }
  }, []);
  React.useEffect(() => {
    void refresh();
    return () => {
      latestRequest.current += 1;
    };
  }, [refresh]);

  if (!view && !error) return null;
  const attention = view?.checks.filter((c) => c.status === "error" || c.status === "warn").length ?? 0;
  return (
    <Card className="mb-4 break-inside-avoid md:mb-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <StethoscopeIcon className="size-4" />
          {t("System diagnostics")}
        </CardTitle>
        <CardDescription>
          {t("Checks the pieces a task needs: database, sandbox, LLM, keys and storage.")}
        </CardDescription>
        <CardAction>
          <Button
            variant="ghost"
            size="icon-xs"
            aria-label={t("Refresh")}
            disabled={loading}
            onClick={() => void refresh()}
          >
            <RefreshCwIcon className={loading ? "size-3.5 animate-spin" : "size-3.5"} />
          </Button>
        </CardAction>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {error && (
          <p className="text-destructive text-xs" role="alert">
            {t("Failed to load the diagnostics: {error}", { error })}
          </p>
        )}
        {view && (
          <>
            <p className="text-muted-foreground text-xs">
              {attention === 0
                ? t("All checks passed.")
                : t("Checks needing attention: {count}.", { count: attention })}
            </p>
            <ul className="flex flex-col gap-3">
              {view.checks.map((check) => (
                <li key={check.id} className="flex flex-col gap-1">
                  <div className="flex items-center justify-between gap-3">
                    <span>{checkTitle(check.id)}</span>
                    <span
                      className={`inline-flex h-5 shrink-0 items-center rounded-4xl px-2 font-medium text-xs ${statusClass[check.status] ?? statusClass.skip}`}
                    >
                      {statusLabel(check.status)}
                    </span>
                  </div>
                  <p className="break-words font-mono text-muted-foreground text-xs">{check.detail}</p>
                  {check.hint && <p className="text-muted-foreground text-xs">{hintText(check.hint)}</p>}
                </li>
              ))}
            </ul>
            <p className="text-muted-foreground text-xs">
              {view.build.commit
                ? t("Build {version} ({commit})", { version: view.build.version, commit: view.build.commit })
                : view.build.version}
            </p>
          </>
        )}
      </CardContent>
    </Card>
  );
}
