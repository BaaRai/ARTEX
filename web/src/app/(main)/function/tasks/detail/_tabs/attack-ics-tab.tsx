"use client";

import * as React from "react";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { AttackMatrix, AttackObject } from "@/lib/types";

export function AttackICSTab({ taskId }: { taskId: string }) {
  const [matrix, setMatrix] = React.useState<AttackMatrix | null>(null);
  const [assets, setAssets] = React.useState<AttackObject[]>([]);
  const [assetText, setAssetText] = React.useState("");
  const [mapped, setMapped] = React.useState(0);
  const [busy, setBusy] = React.useState(false);

  const loadAssets = React.useCallback(async () => {
    const res = await api.attackSearch({ domain: "ics", kind: "asset", limit: 50 });
    setAssets(res.objects);
  }, []);

  React.useEffect(() => {
    api
      .attackMatrix("ics")
      .then(setMatrix)
      .catch((e) => toast.error(String(e)));
    void loadAssets().catch((e) => toast.error(String(e)));
    api
      .attackMappings(taskId)
      .then((res) => setMapped(res.mappings.length))
      .catch((e) => toast.error(String(e)));
  }, [loadAssets, taskId]);

  async function searchAssets() {
    setBusy(true);
    try {
      const res = await api.attackSearch({
        domain: "ics",
        kind: "asset",
        text: assetText,
        limit: 50,
      });
      setAssets(res.objects);
    } catch (e) {
      toast.error(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader className="flex flex-row items-center justify-between gap-3">
          <CardTitle>{t("Embedded ICS matrix")}</CardTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Badge variant="secondary">{t("Mapped evidence: {n}", { n: mapped })}</Badge>
            <Button variant="outline" size="sm" asChild>
              <a href="https://attack.mitre.org/matrices/ics/" target="_blank" rel="noreferrer">
                {t("Open ICS matrix")}
              </a>
            </Button>
          </div>
        </CardHeader>
        <CardContent>
          {!matrix ? (
            <p className="text-sm text-muted-foreground">{t("Loading")}</p>
          ) : (
            <div className="grid gap-3 lg:grid-cols-3 xl:grid-cols-4">
              {matrix.tactics.map(({ tactic, techniques }) => {
                const subCount = techniques.reduce((sum, row) => sum + row.subtechniques.length, 0);
                return (
                  <div key={tactic.id} className="rounded-lg border p-3">
                    <div className="mb-2 flex items-start justify-between gap-2">
                      <div>
                        <Badge variant="outline">{tactic.external_id}</Badge>
                        <div className="mt-2 text-sm font-medium">{tactic.name}</div>
                      </div>
                      <a
                        href={tactic.url || "https://attack.mitre.org/matrices/ics/"}
                        target="_blank"
                        rel="noreferrer"
                        className="text-xs text-primary underline"
                      >
                        {t("Open")}
                      </a>
                    </div>
                    <div className="mb-2 flex gap-2 text-xs text-muted-foreground">
                      <span>{t("Techniques: {n}", { n: techniques.length })}</span>
                      <span>{t("Subtechniques: {n}", { n: subCount })}</span>
                    </div>
                    <div className="max-h-52 space-y-1 overflow-y-auto pr-1">
                      {techniques.map(({ technique, subtechniques }) => (
                        <div key={technique.id} className="text-xs">
                          <a
                            href={technique.url}
                            target="_blank"
                            rel="noreferrer"
                            className="underline"
                          >
                            {technique.external_id}
                          </a>{" "}
                          {technique.name}
                          {subtechniques.length > 0 ? (
                            <span className="text-muted-foreground"> (+{subtechniques.length})</span>
                          ) : null}
                        </div>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>{t("ICS assets")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex gap-2">
            <Input
              value={assetText}
              onChange={(e) => setAssetText(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") void searchAssets();
              }}
              placeholder={t("Search ICS assets")}
            />
            <Button onClick={() => void searchAssets()} disabled={busy}>
              {t("Search catalog")}
            </Button>
          </div>
          {assets.length === 0 ? (
            <p className="text-sm text-muted-foreground">{t("No objects found")}</p>
          ) : (
            <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-3">
              {assets.map((asset) => (
                <div key={asset.id} className="rounded-lg border p-3 text-sm">
                  <div className="flex items-start justify-between gap-2">
                    <a
                      href={asset.url}
                      target="_blank"
                      rel="noreferrer"
                      className="font-medium underline"
                    >
                      {asset.name}
                    </a>
                    <Badge variant="outline">{asset.external_id}</Badge>
                  </div>
                  {asset.description ? (
                    <p className="mt-2 line-clamp-3 text-xs text-muted-foreground">
                      {asset.description}
                    </p>
                  ) : null}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
