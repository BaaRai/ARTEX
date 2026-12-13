"use client";

import * as React from "react";

import { Loader2Icon, PlusIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import type { LLMProfileKey } from "@/lib/types";
import { cn } from "@/lib/utils";

function isCooling(key: LLMProfileKey): boolean {
  return !!key.cooldown_until && Date.parse(key.cooldown_until) > Date.now();
}

// The keyring section of the profile editor (existing profiles only): list the
// profile's keys with enable switches, cooldown state, per-key test and delete,
// plus an add-key form. Keys are managed through the API immediately (not via
// the profile form's Save); onChanged notifies the sheet so the profile list
// can be refreshed when the drawer closes.
export function ProfileKeysSection({
  profileId,
  initialKeys,
  onChanged,
  onBusyChange,
}: {
  profileId: string;
  initialKeys: LLMProfileKey[];
  onChanged?: (keys: LLMProfileKey[]) => void;
  onBusyChange?: (busy: boolean) => void;
}) {
  const [keys, setKeys] = React.useState(initialKeys);
  const keysRef = React.useRef(initialKeys);
  const [label, setLabel] = React.useState("");
  const [newKey, setNewKey] = React.useState("");
  const [adding, setAdding] = React.useState(false);
  const [togglingId, setTogglingId] = React.useState<string | null>(null);
  const [testingId, setTestingId] = React.useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = React.useState<string | null>(null);
  const [deletingId, setDeletingId] = React.useState<string | null>(null);

  const busy = adding || togglingId !== null || testingId !== null || deletingId !== null;
  React.useEffect(() => {
    onBusyChange?.(busy);
  }, [busy, onBusyChange]);

  // Commits always derive from keysRef (the latest committed list), never
  // from a stale render snapshot, so overlapping operations cannot
  // overwrite each other's results.
  function commit(next: LLMProfileKey[]) {
    keysRef.current = next;
    setKeys(next);
    onChanged?.(next);
  }

  async function addKey(e: React.FormEvent) {
    e.preventDefault();
    if (adding) return;
    if (!newKey.trim()) {
      toast.error(t("Enter an API key to add"));
      return;
    }
    setAdding(true);
    try {
      const created = await api.addLLMProfileKey(profileId, label.trim(), newKey.trim());
      commit([...keysRef.current, created]);
      setLabel("");
      setNewKey("");
      toast.success(t("API key added"));
    } catch (err) {
      toast.error(t("Add key failed: {error}", { error: (err as Error).message }));
    } finally {
      setAdding(false);
    }
  }

  async function toggleKey(key: LLMProfileKey, enabled: boolean) {
    if (togglingId) return;
    setTogglingId(key.id);
    try {
      const updated = await api.updateLLMProfileKey(profileId, key.id, { enabled });
      commit(keysRef.current.map((k) => (k.id === key.id ? updated : k)));
    } catch (err) {
      toast.error(t("Failed to update key: {error}", { error: (err as Error).message }));
    } finally {
      setTogglingId(null);
    }
  }

  async function testKey(key: LLMProfileKey) {
    if (testingId) return;
    setTestingId(key.id);
    try {
      const r = await api.testLLMProfileKey(profileId, key.id);
      if (r.ok) {
        toast.success(t("Key test succeeded · {latency}ms", { latency: r.latency_ms ?? "?" }));
      } else {
        toast.error(t("Key test failed: {error}", { error: r.error ?? t("unknown") }));
      }
    } catch (err) {
      toast.error(t("Key test failed: {error}", { error: (err as Error).message }));
    } finally {
      setTestingId(null);
    }
  }

  async function deleteKey(key: LLMProfileKey) {
    if (deletingId) return;
    setDeletingId(key.id);
    try {
      await api.deleteLLMProfileKey(profileId, key.id);
      commit(keysRef.current.filter((k) => k.id !== key.id));
      setConfirmDeleteId(null);
      toast.success(t("Key deleted"));
    } catch (err) {
      toast.error(t("Delete key failed: {error}", { error: (err as Error).message }));
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <section className="grid gap-3 rounded-lg border p-3" aria-label={t("API keys")}>
      <div className="grid gap-0.5">
        <Label className="text-sm">{t("API keys")}</Label>
        <p className="text-muted-foreground text-xs">
          {t("Multiple keys rotate automatically; a failing key cools down and is skipped until it recovers.")}{" "}
          {t("Key changes apply immediately.")}
        </p>
      </div>

      {keys.length === 0 ? (
        <p className="text-muted-foreground text-xs">
          {t("No keys in the keyring yet; the primary key above is used.")}
        </p>
      ) : (
        <div className="grid gap-2">
          {keys.map((key) => {
            const cooling = isCooling(key);
            const fails = key.fail_count ?? 0;
            return (
              <div key={key.id} className={cn("grid gap-2 rounded-lg border p-2.5", !key.enabled && "opacity-60")}>
                <div className="flex flex-wrap items-center gap-2">
                  <div className="grid min-w-0 flex-1 gap-0.5">
                    <span className="truncate font-medium text-sm">{key.label?.trim() || t("Unlabeled key")}</span>
                    <span className="truncate font-mono text-muted-foreground text-xs">{key.hint}</span>
                  </div>
                  {cooling && (
                    <Badge variant="outline" className="border-amber-500/50 text-amber-600 dark:text-amber-400">
                      {t("Cooling down until {time}", {
                        time: formatShortDateTime(key.cooldown_until as string, { seconds: false }),
                      })}
                    </Badge>
                  )}
                  <Switch
                    checked={key.enabled}
                    disabled={busy}
                    onCheckedChange={(v) => void toggleKey(key, v)}
                    aria-label={`${t("Enabled")} — ${key.label?.trim() || key.hint}`}
                  />
                </div>
                {fails > 0 && (
                  <p className="text-muted-foreground text-xs">{t("{count} consecutive failures", { count: fails })}</p>
                )}
                <div className="flex flex-wrap items-center gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() => void testKey(key)}
                  >
                    {testingId === key.id ? <Loader2Icon className="animate-spin" /> : null}
                    {t("Test")}
                  </Button>
                  {confirmDeleteId === key.id ? (
                    <>
                      <span className="text-xs">
                        {t("Delete this key?")}{" "}
                        {keys.length === 1 && (
                          <span className="text-amber-600 dark:text-amber-400">
                            {t("Deleting the last key makes the saved primary key active again.")}
                          </span>
                        )}
                      </span>
                      <Button
                        type="button"
                        size="sm"
                        variant="destructive"
                        disabled={busy}
                        onClick={() => void deleteKey(key)}
                      >
                        {deletingId === key.id ? <Loader2Icon className="animate-spin" /> : null}
                        {t("Delete")}
                      </Button>
                      <Button
                        type="button"
                        size="sm"
                        variant="ghost"
                        disabled={busy}
                        onClick={() => setConfirmDeleteId(null)}
                      >
                        {t("Cancel")}
                      </Button>
                    </>
                  ) : (
                    <Button
                      type="button"
                      size="sm"
                      variant="ghost"
                      className="text-destructive"
                      disabled={busy}
                      aria-label={t("Delete key")}
                      onClick={() => setConfirmDeleteId(key.id)}
                    >
                      <Trash2Icon />
                      {t("Delete")}
                    </Button>
                  )}
                </div>
              </div>
            );
          })}
        </div>
      )}

      <form className="grid gap-2 border-t pt-3" onSubmit={(e) => void addKey(e)}>
        <div className="grid gap-2">
          <Label htmlFor={`p-key-label-${profileId}`}>{t("Key label")}</Label>
          <Input
            id={`p-key-label-${profileId}`}
            placeholder={t("NVIDIA account 2")}
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            autoComplete="off"
            spellCheck={false}
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor={`p-new-key-${profileId}`}>{t("New API key")}</Label>
          <div className="flex gap-2">
            <Input
              id={`p-new-key-${profileId}`}
              type="password"
              placeholder="sk-…"
              value={newKey}
              onChange={(e) => setNewKey(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              data-1p-ignore="true"
              data-lpignore="true"
            />
            <Button type="submit" variant="outline" className="shrink-0" disabled={busy}>
              {adding ? <Loader2Icon className="animate-spin" /> : <PlusIcon />}
              {t("Add key")}
            </Button>
          </div>
        </div>
      </form>
    </section>
  );
}
