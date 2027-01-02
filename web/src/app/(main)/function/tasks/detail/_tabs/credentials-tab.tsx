"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PlusIcon, TrashIcon } from "lucide-react";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { POLL, refreshQueries } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";

import { credentialsTabReducer, initialCredentialsTabState } from "../_state/credentials-tab.reducer";

// Credentials tab (#3): the task's test accounts — user-declared (program alias
// accounts) and agent-recorded (accounts the workers registered themselves).
// Passwords are masked server-side and never sent to the browser.
export function CredentialsTab({ taskId }: { taskId: string }) {
  const [state, dispatch] = React.useReducer(credentialsTabReducer, initialCredentialsTabState);
  const { error, form } = state;
  const { domain, username, password, note } = form;
  const queryClient = useQueryClient();

  // Agent runs can record credentials mid-task; a light poll keeps the tab current.
  const credentials = useQuery({
    queryKey: queryKeys.taskCredentials(taskId),
    queryFn: () => api.taskCredentials(taskId),
    refetchInterval: 15000,
    ...POLL,
  });
  const items = credentials.data ?? null;
  const credentialsSeen = useReadState(queryKeys.taskCredentials(taskId), { silent: true }).seen;
  React.useEffect(() => {
    if (credentials.dataUpdatedAt) dispatch({ type: "errorCleared" });
  }, [credentials.dataUpdatedAt]);
  const reload = () => void refreshQueries(queryClient, { queryKey: queryKeys.taskCredentials(taskId) });

  const addCredential = useMutation({
    mutationFn: (task: string) =>
      api.addTaskCredential(task, {
        domain: domain.trim(),
        username: username.trim(),
        password, // empty = "agent generates and records it"
        note: note.trim(),
      }),
    onSuccess: (_, task) => {
      dispatch({ type: "credentialAdded" });
      void refreshQueries(queryClient, { queryKey: queryKeys.taskCredentials(task) });
    },
    onError: (e) => dispatch({ type: "failed", error: e.message }),
    onSettled: () => {
      addCredential.reset();
    },
    gcTime: 0,
  });
  const adding = addCredential.isPending;

  function add() {
    if (!domain.trim() || !username.trim()) return;
    addCredential.mutate(taskId);
  }

  async function remove(id: number) {
    try {
      await api.deleteTaskCredential(taskId, id);
      reload();
    } catch (e) {
      dispatch({ type: "failed", error: (e as Error).message });
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Test accounts")}</CardTitle>
        <CardDescription>
          {t(
            "Test accounts for this task. Entries with an empty password mean the agent registers that account and records it. Agent-recorded accounts appear here automatically.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        {credentials.isError && (
          <ReadErrorNotice error={credentials.error} onRetry={() => void credentials.refetch()} />
        )}
        {items === null ? (
          credentials.isError ? null : (
            <Skeleton className="h-24 w-full" />
          )
        ) : items.length === 0 && credentials.isError ? null : items.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("No test accounts")}</EmptyTitle>
              <EmptyDescription>
                {t(
                  "Add one below, or declare them when creating the task — the agent reuses them for authenticated testing.",
                )}
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <div className="flex flex-col divide-y">
            {items.map((c) => (
              <div key={c.id} className="flex flex-wrap items-center gap-2 py-2.5">
                <code className="text-sm font-medium">{c.domain}</code>
                <span className="text-muted-foreground text-sm">{c.username}</span>
                <Badge variant={c.source === "agent" ? "secondary" : "outline"}>
                  {c.source === "agent" ? t("agent-recorded") : t("declared")}
                </Badge>
                <div className="ms-auto flex items-center gap-1">
                  <code className="max-w-40 truncate rounded bg-muted px-2 py-0.5 text-sm">
                    {c.password === "" && !c.secrets?.length ? t("— agent generates —") : t("stored, hidden")}
                  </code>
                  <Button
                    size="icon"
                    variant="ghost"
                    className="size-7"
                    aria-label={t("Delete credential")}
                    disabled={!credentialsSeen}
                    onClick={() => remove(c.id)}
                  >
                    <TrashIcon />
                  </Button>
                </div>
                {c.note ? <p className="text-muted-foreground w-full text-xs">{c.note}</p> : null}
              </div>
            ))}
          </div>
        )}
        <div className="grid gap-2 sm:grid-cols-[1fr_1fr_1fr_auto]">
          <Input
            placeholder={t("domain (e.g. target.example.com)")}
            value={domain}
            disabled={adding}
            onChange={(e) => dispatch({ type: "formFieldChanged", patch: { domain: e.target.value } })}
          />
          <Input
            placeholder={t("email or username")}
            value={username}
            disabled={adding}
            onChange={(e) => dispatch({ type: "formFieldChanged", patch: { username: e.target.value } })}
          />
          <Input
            placeholder={t("password (empty = agent generates)")}
            type="password"
            autoComplete="new-password"
            value={password}
            disabled={adding}
            onChange={(e) => dispatch({ type: "formFieldChanged", patch: { password: e.target.value } })}
          />
          <Button variant="outline" disabled={adding || !domain.trim() || !username.trim()} onClick={add}>
            <PlusIcon /> {t("Add")}
          </Button>
          <Input
            className="sm:col-span-4"
            placeholder={t("note (optional, e.g. program alias account)")}
            value={note}
            disabled={adding}
            onChange={(e) => dispatch({ type: "formFieldChanged", patch: { note: e.target.value } })}
          />
        </div>
        <p className="text-muted-foreground text-sm">
          {t(
            "Test accounts reused by the agent for authenticated testing. Leave the password empty to have the agent register that account itself and record the password it chose. Use dedicated test accounts only — anything declared here is sent to the configured LLM provider during the task.",
          )}
        </p>
      </CardContent>
    </Card>
  );
}
