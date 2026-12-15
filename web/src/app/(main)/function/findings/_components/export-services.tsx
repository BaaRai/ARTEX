"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { FindingExportService } from "@/lib/types";

const EMPTY_DRAFT = { name: "", url: "", method: "POST" as "POST" | "PUT" | "PATCH", headers: "{}", body_template: "" };

export function FindingExportServices({
  value,
  onChange,
  disabled,
}: {
  value: number | null;
  onChange: (id: number | null) => void;
  disabled: boolean;
}) {
  const [services, setServices] = React.useState<FindingExportService[]>([]);
  const [loaded, setLoaded] = React.useState(false);
  const [loadError, setLoadError] = React.useState("");
  const [editor, setEditor] = React.useState<FindingExportService | null | undefined>();
  const [draft, setDraft] = React.useState(EMPTY_DRAFT);
  const [saving, setSaving] = React.useState(false);
  const [error, setError] = React.useState("");
  const busy = disabled || saving;

  React.useEffect(() => {
    let disposed = false;
    api.findingExportServices().then(
      (items) => {
        if (!disposed) {
          setServices(items);
          setLoaded(true);
        }
      },
      (err: Error) => {
        if (!disposed) setLoadError(err.message);
      },
    );
    return () => {
      disposed = true;
    };
  }, []);

  function edit(service: FindingExportService | null) {
    setEditor(service);
    setDraft(
      service
        ? {
            name: service.name,
            url: service.config.url,
            method: service.config.method ?? "POST",
            headers:
              typeof service.config.headers === "string"
                ? service.config.headers
                : JSON.stringify(service.config.headers ?? {}, null, 2),
            body_template: service.config.body_template ?? "",
          }
        : EMPTY_DRAFT,
    );
    setError("");
    onChange(null);
  }

  async function save(event: React.FormEvent) {
    event.preventDefault();
    setError("");
    let headers: FindingExportService["config"]["headers"];
    try {
      headers = draft.headers.startsWith("__masked__") ? draft.headers : JSON.parse(draft.headers || "{}");
      if (
        typeof headers !== "string" &&
        (!headers ||
          Array.isArray(headers) ||
          typeof headers !== "object" ||
          Object.values(headers).some((v) => typeof v !== "string"))
      ) {
        throw new Error();
      }
      if (typeof headers === "string" && !headers.startsWith("__masked__")) throw new Error();
    } catch {
      setError(t("Headers must be a JSON object with string values."));
      return;
    }
    setSaving(true);
    try {
      const service = await api.saveFindingExportService({
        id: editor?.id,
        name: draft.name,
        config: { url: draft.url, method: draft.method, headers, body_template: draft.body_template },
      });
      setServices((items) => [...items.filter((item) => item.id !== service.id), service]);
      setEditor(undefined);
      setDraft(EMPTY_DRAFT);
      onChange(service.id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <Field>
        <FieldLabel htmlFor="export-service">{t("Export service")}</FieldLabel>
        <div className="flex flex-wrap gap-2">
          <Select
            value={value ? String(value) : ""}
            onValueChange={(id) => {
              setEditor(undefined);
              setError("");
              onChange(Number(id));
            }}
            disabled={busy || !loaded}
          >
            <SelectTrigger id="export-service" className="min-w-0 flex-1">
              <SelectValue placeholder={t("Select a service")} />
            </SelectTrigger>
            <SelectContent>
              {services.map((service) => (
                <SelectItem key={service.id} value={String(service.id)}>
                  {service.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button variant="outline" onClick={() => edit(null)} disabled={busy || !loaded}>
            {t("Add service")}
          </Button>
          {value && (
            <Button
              variant="outline"
              onClick={() => edit(services.find((service) => service.id === value) ?? null)}
              disabled={busy || !loaded || !services.some((service) => service.id === value)}
            >
              {t("Edit")}
            </Button>
          )}
        </div>
        {loadError && <FieldDescription role="alert">{loadError}</FieldDescription>}
        {loaded && services.length === 0 && editor === undefined && (
          <FieldDescription>{t("Add a service to send complete finding reports to its API.")}</FieldDescription>
        )}
      </Field>

      {editor !== undefined && (
        <form onSubmit={save} className="flex flex-col gap-4">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="export-service-name">{t("Name")}</FieldLabel>
              <Input
                id="export-service-name"
                value={draft.name}
                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                required
                disabled={busy}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="export-service-url">URL</FieldLabel>
              <Input
                id="export-service-url"
                value={draft.url}
                onChange={(e) => setDraft({ ...draft, url: e.target.value })}
                placeholder="https://example.com/api/findings"
                required
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
              <FieldDescription>
                {t(
                  "URL and headers are encrypted. Keep masked values unchanged to retain saved credentials. Changing the URL requires re-entering headers.",
                )}
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="export-service-method">{t("HTTP method")}</FieldLabel>
              <Select
                value={draft.method}
                onValueChange={(method) => setDraft({ ...draft, method: method as "POST" | "PUT" | "PATCH" })}
                disabled={busy}
              >
                <SelectTrigger id="export-service-method">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {["POST", "PUT", "PATCH"].map((method) => (
                    <SelectItem key={method} value={method}>
                      {method}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="export-service-headers">{t("Request headers (JSON)")}</FieldLabel>
              <Textarea
                id="export-service-headers"
                value={draft.headers}
                onChange={(e) => setDraft({ ...draft, headers: e.target.value })}
                placeholder={'{"Authorization":"Bearer YOUR_TOKEN"}'}
                rows={3}
                autoComplete="off"
                spellCheck={false}
                disabled={busy}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="export-service-template">{t("JSON body template (optional)")}</FieldLabel>
              <Textarea
                id="export-service-template"
                value={draft.body_template}
                onChange={(e) => setDraft({ ...draft, body_template: e.target.value })}
                placeholder={'{"source":"artex","count":{{.Count}},"findings":{{json .Findings}}}'}
                rows={4}
                spellCheck={false}
                disabled={busy}
              />
              <FieldDescription>
                {t(
                  "Go template: .Count and .Findings include full reports. Use {{json .Findings}} or loop over .Findings with fields such as .Name, .Report and .Evidence. Leave blank for the default JSON body.",
                )}
              </FieldDescription>
            </Field>
          </FieldGroup>
          {error && (
            <p role="alert" className="text-destructive text-sm">
              {error}
            </p>
          )}
          <div className="flex justify-end gap-2">
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                onChange(editor?.id ?? null);
                setEditor(undefined);
                setDraft(EMPTY_DRAFT);
              }}
              disabled={busy}
            >
              {t("Cancel")}
            </Button>
            <Button type="submit" disabled={busy}>
              {saving && <Spinner />}
              {t("Save service")}
            </Button>
          </div>
        </form>
      )}
    </div>
  );
}
