"use client";

import * as React from "react";

import { CheckCircle2Icon, CloudIcon, Loader2Icon, LockIcon, ShieldIcon, XCircleIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { S3StorageConfig, S3StorageTestResponse } from "@/lib/types";

export const EMPTY_S3_CONFIG: S3StorageConfig = {
  enabled: true,
  endpoint: "",
  region: "us-east-1",
  bucket: "",
  prefix: "",
  access_key_id: "",
  secret_access_key: "",
  force_path_style: false,
  insecure_skip_verify: false,
  crypt_enabled: false,
  crypt_password: "",
  crypt_salt: "",
  crypt_passwords_obscured: false,
  crypt_filename_encryption: "standard",
  crypt_directory_name_encryption: true,
  crypt_filename_encoding: "base32",
  tor_proxy: "socks5h://127.0.0.1:9050",
  tor_for_uploads: false,
  tor_for_downloads: false,
};

export function S3ConfigDialog({
  open,
  onOpenChange,
  initialConfig,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  initialConfig: S3StorageConfig;
  onSaved: (cfg: S3StorageConfig, configured: boolean) => void;
}) {
  const [form, setForm] = React.useState<S3StorageConfig>(initialConfig);
  const [saving, setSaving] = React.useState(false);
  const [testing, setTesting] = React.useState(false);
  const [testResult, setTestResult] = React.useState<S3StorageTestResponse | null>(null);

  React.useEffect(() => {
    if (open) {
      setForm(initialConfig);
      setTestResult(null);
    }
  }, [open, initialConfig]);

  const patch = (next: Partial<S3StorageConfig>) => {
    setForm((cur) => ({ ...cur, ...next }));
    setTestResult(null);
  };

  const handleTest = () => {
    setTesting(true);
    setTestResult(null);
    api
      .s3TestConfig(form)
      .then((res) => setTestResult(res))
      .catch((err) => setTestResult({ ok: false, error: (err as Error).message }))
      .finally(() => setTesting(false));
  };

  const handleSave = () => {
    setSaving(true);
    api
      .s3PutConfig(form)
      .then((res) => {
        toast.success(t("Saved"));
        onSaved(res.config, res.configured);
        onOpenChange(false);
      })
      .catch((err) => toast.error(t("Save failed: {error}", { error: (err as Error).message })))
      .finally(() => setSaving(false));
  };

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <CloudIcon className="size-4 text-sky-500" />
            {t("S3 Storage")}
          </DialogTitle>
          <DialogDescription>
            {t("Connect an S3-compatible bucket to browse and preview files live without syncing locally.")}
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-4 py-2">
          <div className="flex items-center justify-between rounded-md border p-3">
            <div>
              <Label htmlFor="s3-enabled" className="text-sm font-medium">
                {t("Enable S3 Storage")}
              </Label>
              <p className="text-muted-foreground text-xs">
                {t("Credentials and rclone crypt keys are encrypted at rest.")}
              </p>
            </div>
            <Switch id="s3-enabled" checked={form.enabled} onCheckedChange={(v) => patch({ enabled: v })} />
          </div>

          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <div className="space-y-1.5 sm:col-span-2">
              <Label htmlFor="s3-endpoint">{t("Endpoint URL")}</Label>
              <Input
                id="s3-endpoint"
                placeholder="https://s3.eu-central-1.wasabisys.com"
                value={form.endpoint}
                onChange={(e) => patch({ endpoint: e.target.value })}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="s3-bucket">{t("Bucket")}</Label>
              <Input
                id="s3-bucket"
                placeholder="my-bucket"
                value={form.bucket}
                onChange={(e) => patch({ bucket: e.target.value })}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="s3-region">{t("Region")}</Label>
              <Input
                id="s3-region"
                placeholder="us-east-1"
                value={form.region}
                onChange={(e) => patch({ region: e.target.value })}
              />
            </div>

            <div className="space-y-1.5 sm:col-span-2">
              <Label htmlFor="s3-prefix">{t("Base prefix (optional)")}</Label>
              <Input
                id="s3-prefix"
                placeholder="engagements/2026"
                value={form.prefix}
                onChange={(e) => patch({ prefix: e.target.value })}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="s3-ak">{t("Access Key ID")}</Label>
              <Input
                id="s3-ak"
                autoComplete="off"
                value={form.access_key_id}
                onChange={(e) => patch({ access_key_id: e.target.value })}
              />
            </div>

            <div className="space-y-1.5">
              <Label htmlFor="s3-sk">{t("Secret Access Key")}</Label>
              <Input
                id="s3-sk"
                type="password"
                autoComplete="new-password"
                value={form.secret_access_key}
                onChange={(e) => patch({ secret_access_key: e.target.value })}
              />
            </div>
          </div>

          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <Label htmlFor="s3-path-style" className="text-xs font-normal">
              {t("Force path-style URLs (MinIO / custom S3)")}
            </Label>
            <Switch
              id="s3-path-style"
              checked={form.force_path_style}
              onCheckedChange={(v) => patch({ force_path_style: v })}
            />
          </div>

          <div className="flex items-center justify-between rounded-md border px-3 py-2">
            <Label htmlFor="s3-insecure-tls" className="text-xs font-normal">
              {t("Skip TLS certificate verification (self-signed HTTPS)")}
            </Label>
            <Switch
              id="s3-insecure-tls"
              checked={Boolean(form.insecure_skip_verify)}
              onCheckedChange={(v) => patch({ insecure_skip_verify: v })}
            />
          </div>

          {/* rclone crypt runtime decryption section */}
          <div className="space-y-3 rounded-md border p-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <LockIcon className="size-4 text-amber-500" />
                <div>
                  <Label htmlFor="s3-crypt" className="text-sm font-medium">
                    {t("rclone Crypt (runtime decryption)")}
                  </Label>
                  <p className="text-muted-foreground text-xs">
                    {t("Decrypt folder names, file names, and file contents on the fly.")}
                  </p>
                </div>
              </div>
              <Switch id="s3-crypt" checked={form.crypt_enabled} onCheckedChange={(v) => patch({ crypt_enabled: v })} />
            </div>

            {form.crypt_enabled && (
              <div className="grid grid-cols-1 gap-3 border-t pt-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label htmlFor="s3-crypt-pw">{t("Password (password)")}</Label>
                  <Input
                    id="s3-crypt-pw"
                    type="password"
                    autoComplete="new-password"
                    value={form.crypt_password}
                    onChange={(e) => patch({ crypt_password: e.target.value })}
                  />
                </div>

                <div className="space-y-1.5">
                  <Label htmlFor="s3-crypt-salt">{t("Salt (password2, optional)")}</Label>
                  <Input
                    id="s3-crypt-salt"
                    type="password"
                    autoComplete="new-password"
                    value={form.crypt_salt}
                    onChange={(e) => patch({ crypt_salt: e.target.value })}
                  />
                </div>

                <div className="flex items-center justify-between sm:col-span-2">
                  <Label htmlFor="s3-crypt-obscured" className="text-xs font-normal">
                    {t("Passwords are obscured (copied from rclone.conf)")}
                  </Label>
                  <Switch
                    id="s3-crypt-obscured"
                    checked={form.crypt_passwords_obscured}
                    onCheckedChange={(v) => patch({ crypt_passwords_obscured: v })}
                  />
                </div>

                <div className="space-y-1.5">
                  <Label>{t("Filename encryption")}</Label>
                  <Select
                    value={form.crypt_filename_encryption}
                    onValueChange={(v) => patch({ crypt_filename_encryption: v as "standard" | "off" })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="standard">standard</SelectItem>
                      <SelectItem value="off">off</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="space-y-1.5">
                  <Label>{t("Filename encoding")}</Label>
                  <Select
                    value={form.crypt_filename_encoding}
                    onValueChange={(v) => patch({ crypt_filename_encoding: v as "base32" | "base64" })}
                  >
                    <SelectTrigger>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="base32">base32</SelectItem>
                      <SelectItem value="base64">base64</SelectItem>
                    </SelectContent>
                  </Select>
                </div>

                <div className="flex items-center justify-between sm:col-span-2">
                  <Label htmlFor="s3-crypt-dirs" className="text-xs font-normal">
                    {t("Encrypt directory names")}
                  </Label>
                  <Switch
                    id="s3-crypt-dirs"
                    checked={form.crypt_directory_name_encryption}
                    onCheckedChange={(v) => patch({ crypt_directory_name_encryption: v })}
                  />
                </div>
              </div>
            )}
          </div>

          {/* Optional Tor SOCKS5 routing (independent for uploads vs downloads) */}
          <div className="space-y-3 rounded-md border p-3">
            <div className="flex items-center gap-2">
              <ShieldIcon className="size-4 text-violet-500" />
              <div>
                <p className="font-medium text-sm">{t("Tor routing (SOCKS5, optional)")}</p>
                <p className="text-muted-foreground text-xs">
                  {t("Route uploads and downloads independently through Tor with remote DNS resolution.")}
                </p>
              </div>
            </div>

            <div className="space-y-2 border-t pt-3">
              <div className="flex items-center justify-between">
                <Label htmlFor="s3-tor-up" className="font-normal text-xs">
                  {t("Route uploads through Tor (Target → S3)")}
                </Label>
                <Switch
                  id="s3-tor-up"
                  checked={form.tor_for_uploads}
                  onCheckedChange={(v) => patch({ tor_for_uploads: v })}
                />
              </div>
              <div className="flex items-center justify-between">
                <Label htmlFor="s3-tor-down" className="font-normal text-xs">
                  {t("Route downloads & browsing through Tor (S3 → Workspace)")}
                </Label>
                <Switch
                  id="s3-tor-down"
                  checked={form.tor_for_downloads}
                  onCheckedChange={(v) => patch({ tor_for_downloads: v })}
                />
              </div>

              {(form.tor_for_uploads || form.tor_for_downloads) && (
                <div className="space-y-1.5 pt-1">
                  <Label htmlFor="s3-tor-proxy">{t("Tor SOCKS5 proxy")}</Label>
                  <Input
                    id="s3-tor-proxy"
                    placeholder="socks5h://127.0.0.1:9050"
                    value={form.tor_proxy}
                    onChange={(e) => patch({ tor_proxy: e.target.value })}
                  />
                </div>
              )}
            </div>
          </div>

          {testResult && (
            <div
              className={
                testResult.ok
                  ? "flex flex-col gap-1.5 rounded-md border border-emerald-500/30 bg-emerald-500/5 p-3 text-xs"
                  : "flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/5 p-3 text-destructive text-xs"
              }
            >
              {testResult.ok ? (
                <>
                  <div className="flex items-center gap-1.5 font-medium text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2Icon className="size-4 shrink-0" />
                    <span>{t("Connection successful")}</span>
                  </div>
                  {testResult.samples && testResult.samples.length > 0 && (
                    <div className="flex flex-wrap gap-1 pt-0.5">
                      {testResult.samples.map((s) => (
                        <Badge key={s} variant="secondary" className="font-mono text-[10px]">
                          {s}
                        </Badge>
                      ))}
                    </div>
                  )}
                </>
              ) : (
                <>
                  <XCircleIcon className="mt-0.5 size-4 shrink-0" />
                  <span className="break-all">{testResult.error}</span>
                </>
              )}
            </div>
          )}
        </div>

        <DialogFooter className="gap-2">
          <Button type="button" variant="outline" onClick={handleTest} disabled={testing || saving}>
            {testing && <Loader2Icon className="size-3.5 animate-spin" />}
            {t("Test connection")}
          </Button>
          <Button type="button" onClick={handleSave} disabled={saving || testing}>
            {saving && <Loader2Icon className="size-3.5 animate-spin" />}
            {t("Save")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
