"use client";

import * as React from "react";

import { Building2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/spinner";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Company, Task, TaskCompanyLink } from "@/lib/types";

/**
 * CompanyScopePanel is the operator path to a task's company scope (issue
 * #1679). It lists every link with its approval state, because an unapproved
 * link is visible in the table but does not filter the list or attribute assets,
 * and it lets an operator attach, approve or remove one without a restart.
 */
export function CompanyScopePanel({ task }: { task: Task }) {
  const [links, setLinks] = React.useState<TaskCompanyLink[]>([]);
  const [companies, setCompanies] = React.useState<Company[]>([]);
  const [selected, setSelected] = React.useState("");
  const [busy, setBusy] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);
  const terminal = ["done", "failed", "timeout"].includes(task.status);

  const load = React.useCallback(async () => {
    try {
      const [nextLinks, nextCompanies] = await Promise.all([api.taskCompanies(task.id), api.companies()]);
      setLinks(nextLinks);
      setCompanies(nextCompanies);
    } catch (e) {
      toast.error(t("Reading the company scope failed: {error}", { error: (e as Error).message }));
    } finally {
      setLoading(false);
    }
  }, [task.id]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const attached = new Set(links.map((link) => link.company_id));
  const available = companies.filter((company) => !attached.has(company.id));

  async function attach() {
    const companyID = Number(selected);
    if (!companyID) return;
    setBusy("attach");
    try {
      setLinks(await api.linkTaskCompany(task.id, companyID, true));
      setSelected("");
      toast.success(t("Company attached"));
    } catch (e) {
      toast.error(t("Attaching the company failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  }

  async function approve(companyID: number) {
    setBusy(`approve-${companyID}`);
    try {
      setLinks(await api.linkTaskCompany(task.id, companyID, true));
    } catch (e) {
      toast.error(t("Approving the company link failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  }

  async function remove(companyID: number) {
    setBusy(`remove-${companyID}`);
    try {
      await api.unlinkTaskCompany(task.id, companyID);
      setLinks(links.filter((link) => link.company_id !== companyID));
      toast.success(t("Company link removed"));
    } catch (e) {
      toast.error(t("Removing the company link failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(null);
    }
  }

  return (
    <Card className="mx-4 mt-4 lg:mx-6">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm">
          <Building2Icon className="size-4" />
          {t("Company scope")}
        </CardTitle>
        <CardDescription>
          {t(
            "The companies attached to this task. Only an approved link filters the task list and attributes the task's assets to that company.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {loading ? (
          <Spinner />
        ) : links.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t("No company is attached yet.")}</p>
        ) : (
          <ul className="flex flex-col gap-2">
            {links.map((link) => (
              <li key={link.company_id} className="flex items-center justify-between gap-2 rounded-md border px-3 py-2">
                <span className="flex min-w-0 items-center gap-2">
                  <span className="truncate text-sm font-medium">{link.name || `#${link.company_id}`}</span>
                  {link.approved_by_operator ? (
                    <Badge variant="outline">{t("Approved")}</Badge>
                  ) : (
                    <Badge variant="secondary">{t("Not approved")}</Badge>
                  )}
                </span>
                <span className="flex items-center gap-1">
                  {!link.approved_by_operator && !terminal && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy !== null}
                      onClick={() => void approve(link.company_id)}
                    >
                      {busy === `approve-${link.company_id}` && <Spinner data-icon="inline-start" />}
                      {t("Approve")}
                    </Button>
                  )}
                  {!terminal && (
                    <Button
                      size="icon-sm"
                      variant="ghost"
                      aria-label={t("Remove company link")}
                      disabled={busy !== null}
                      onClick={() => void remove(link.company_id)}
                    >
                      {busy === `remove-${link.company_id}` ? <Spinner /> : <XIcon />}
                    </Button>
                  )}
                </span>
              </li>
            ))}
          </ul>
        )}
        {!terminal && (
          <div className="flex flex-wrap items-center gap-2">
            <select
              aria-label={t("Company to attach")}
              className="h-9 min-w-56 rounded-md border bg-background px-2 text-sm"
              value={selected}
              onChange={(event) => setSelected(event.target.value)}
            >
              <option value="">{t("Choose a company")}</option>
              {available.map((company) => (
                <option key={company.id} value={company.id}>
                  {company.name}
                </option>
              ))}
            </select>
            <Button variant="outline" disabled={!selected || busy !== null} onClick={() => void attach()}>
              {busy === "attach" && <Spinner data-icon="inline-start" />}
              {t("Attach company")}
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
