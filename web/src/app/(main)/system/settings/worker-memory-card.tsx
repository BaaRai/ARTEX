"use client";

import * as React from "react";

import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { WorkerMemorySettings } from "@/lib/types";

type Mode = "default" | "custom" | "unlimited";
type Unit = "m" | "g";

const MiB = 1024 * 1024;
const GiB = 1024 * MiB;

// specRE mirrors the runner's parser: digits with an optional binary suffix.
const specRE = /^([0-9]+)(b|kb|kib|m|mb|mib|g|gb|gib)?$/;

// splitSpec reads a stored spec into the card's mode and inputs. A spec the
// inputs cannot reproduce exactly is shown rounded to MiB and re-serialized
// on save.
function splitSpec(spec: string): { mode: Mode; amount: string; unit: Unit } {
  const s = (spec || "").trim();
  if (s === "") return { mode: "default", amount: "", unit: "g" };
  if (s.toLowerCase() === "unlimited") return { mode: "unlimited", amount: "", unit: "g" };
  const m = specRE.exec(s.toLowerCase());
  if (!m) return { mode: "custom", amount: s, unit: "g" };
  let mult = 1;
  switch (m[2] ?? "") {
    case "k":
    case "ki":
    case "kb":
    case "kib":
      mult = 1024;
      break;
    case "m":
    case "mi":
    case "mb":
    case "mib":
      mult = MiB;
      break;
    case "g":
    case "gi":
    case "gb":
    case "gib":
      mult = GiB;
      break;
  }
  const bytes = Number(m[1]) * mult;
  if (bytes % GiB === 0) return { mode: "custom", amount: String(bytes / GiB), unit: "g" };
  if (bytes % MiB === 0) return { mode: "custom", amount: String(bytes / MiB), unit: "m" };
  return { mode: "custom", amount: String(Math.round(bytes / MiB)), unit: "m" };
}

export function WorkerMemoryCard() {
  const [loaded, setLoaded] = React.useState<WorkerMemorySettings | null>(null);
  const [mode, setMode] = React.useState<Mode>("default");
  const [amount, setAmount] = React.useState("");
  const [unit, setUnit] = React.useState<Unit>("g");
  const [savedSpec, setSavedSpec] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState("");

  const apply = React.useCallback((settings: WorkerMemorySettings) => {
    const parts = splitSpec(settings.worker_memory_limit);
    setMode(parts.mode);
    setAmount(parts.amount);
    setUnit(parts.unit);
    setSavedSpec(settings.worker_memory_limit);
    setLoaded(settings);
  }, []);

  const load = React.useCallback(async () => {
    setBusy(true);
    setError("");
    try {
      apply(await api.workerMemory());
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }, [apply]);
  React.useEffect(() => {
    void load();
  }, [load]);

  const currentSpec = mode === "default" ? "" : mode === "unlimited" ? "unlimited" : `${amount}${unit}`;

  const save = async () => {
    let spec = currentSpec;
    if (mode === "custom") {
      // The runner accepts decimal specs ("1.5g"), so the input keeps the
      // decimal point instead of stripping it into a different number.
      if (!/^[0-9]+(?:\.[0-9]+)?$/.test(amount) || Number(amount) < 1) {
        toast.error(t("Amount must be a positive number"));
        return;
      }
      spec = `${amount}${unit}`;
    }
    setBusy(true);
    setError("");
    try {
      const result = await api.setWorkerMemory(spec);
      apply(result);
      if (result.runner?.error) {
        toast(t("Saved; the runner will apply it when it is next contacted"));
      } else if (result.runner?.warnings?.length) {
        toast(t("Saved with warnings: {warnings}", { warnings: result.runner.warnings.join("; ") }));
      } else {
        toast.success(t("Saved the worker memory limit"));
      }
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const runner = loaded?.runner;
  const runnerLimit =
    runner && runner.worker_memory_bytes === -1 ? t("Unlimited") : (runner?.worker_memory_limit ?? "");

  return (
    <Card data-testid="worker-memory-settings">
      <CardHeader>
        <CardTitle>{t("Worker memory limit")}</CardTitle>
        <CardDescription>
          {t(
            "Hard memory limit of every task worker container. The egress proxy keeps its own 256 MiB cap and stdio MCP containers keep their per-profile memory. A configured limit must sit between 256 MiB and 64 GiB; Unlimited lifts the limit entirely.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <Label htmlFor="worker-memory-mode">{t("Limit")}</Label>
        <div className="flex flex-wrap gap-2">
          <Select value={mode} onValueChange={(v) => setMode(v as Mode)} disabled={busy || loaded === null}>
            <SelectTrigger id="worker-memory-mode" className="w-44">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="default">{t("Runner default")}</SelectItem>
              <SelectItem value="custom">{t("Custom")}</SelectItem>
              <SelectItem value="unlimited">{t("Unlimited")}</SelectItem>
            </SelectContent>
          </Select>
          {mode === "custom" && (
            <>
              <Input
                id="worker-memory-amount"
                type="text"
                inputMode="decimal"
                value={amount}
                placeholder="4"
                className="w-28"
                disabled={busy || loaded === null}
                autoComplete="off"
                onChange={(e) => setAmount(e.target.value.replace(/[^0-9.]/g, ""))}
              />
              <Select value={unit} onValueChange={(v) => setUnit(v as Unit)} disabled={busy || loaded === null}>
                <SelectTrigger aria-label={t("Memory unit")} className="w-28">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="m">{t("MiB")}</SelectItem>
                  <SelectItem value="g">{t("GiB")}</SelectItem>
                </SelectContent>
              </Select>
            </>
          )}
        </div>
        <p className="text-xs text-muted-foreground">
          {t(
            "New workers are created with the limit. Running workers are rewritten in place on Docker; a worker switched to Unlimited is removed and recreated at its next command, so commands running inside it do not survive. On Kubernetes the limit applies when worker pods are recreated. After a runner restart the boot value (ARTEX_WORKER_MEMORY_LIMIT) stands until the panel re-pushes this setting.",
          )}
        </p>
        {runner &&
          (runner.reachable ? (
            <p className="text-xs text-muted-foreground">{t("Runner effective: {limit}", { limit: runnerLimit })}</p>
          ) : (
            <p className="text-xs text-muted-foreground">
              {t("Runner unreachable: {error}", { error: runner.error ?? "" })}
            </p>
          ))}
        {runner?.warnings && runner.warnings.length > 0 && (
          <p className="text-xs text-muted-foreground">
            {t("Warnings: {warnings}", { warnings: runner.warnings.join("; ") })}
          </p>
        )}
        {error && (
          <p role="alert" className="break-words text-sm text-destructive">
            {error}
          </p>
        )}
        <div className="flex gap-2">
          <Button size="sm" onClick={save} disabled={busy || loaded === null || currentSpec === savedSpec}>
            {t("Save")}
          </Button>
          <Button size="sm" variant="outline" onClick={load} disabled={busy}>
            {t("Reload")}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}
