"use client";

import * as React from "react";

import { toast } from "sonner";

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
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { VPNProfile } from "@/lib/types";

import { fileProblem, labelFromFile, maxVPNFileBytes, maxVPNLabelLength } from "./_state/vpn";

// The file, the user name and the password are secrets. They stay in the state of
// an open dialog and in the request: no mutation holds them, because the query
// client keeps the variables of a mutation. Each dialog is mounted only while it
// is open, so closing it forgets them.

type DialogCalls = {
  onClose: () => void;
  onClosed: () => void; // the dialog is gone: put the focus back
  onSaved: (p: VPNProfile) => void;
  onFailed: () => void; // the change may have taken effect all the same
};

/** Runs one request at a time. A failure is shown, and the dialog stays open. */
function useSave(onFailed: () => void) {
  const [saving, setSaving] = React.useState(false);
  const save = async (run: () => Promise<void>) => {
    setSaving(true);
    try {
      await run();
    } catch (e) {
      toast.error(t("Save failed: {error}", { error: e instanceof Error ? e.message : String(e) }));
      onFailed();
    }
    setSaving(false);
  };
  return { saving, save };
}

function FormDialog({
  title,
  description,
  submit,
  saving,
  valid,
  onSubmit,
  onClose,
  onClosed,
  children,
}: {
  title: string;
  description: string;
  submit: string;
  saving: boolean;
  valid: boolean;
  onSubmit: () => void;
  onClose: () => void;
  onClosed: () => void;
  children: React.ReactNode;
}) {
  return (
    <Dialog open onOpenChange={(open) => !open && !saving && onClose()}>
      <DialogContent
        onCloseAutoFocus={(e) => {
          e.preventDefault();
          onClosed();
        }}
      >
        <form
          autoComplete="off"
          className="grid gap-4"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid && !saving) onSubmit();
          }}
        >
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>{description}</DialogDescription>
          </DialogHeader>
          <div className="flex flex-col gap-3">{children}</div>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={saving} onClick={onClose}>
              {t("Cancel")}
            </Button>
            <Button type="submit" disabled={saving || !valid}>
              {submit}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function TextField({
  id,
  label,
  hint,
  onValue,
  ...input
}: { id: string; label: string; hint?: string; onValue: (value: string) => void } & React.ComponentProps<
  typeof Input
>) {
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        autoComplete="off"
        aria-describedby={hint ? `${id}-hint` : undefined}
        onChange={(e) => onValue(e.target.value)}
        {...input}
      />
      {hint && (
        <p id={`${id}-hint`} className="text-muted-foreground text-xs">
          {hint}
        </p>
      )}
    </div>
  );
}

const dnsHint = () =>
  t("Optional: up to 4 IP addresses separated by commas, used instead of the DNS servers of the VPN.");

type Login = { username: string; password: string };
const emptyLogin: Login = { username: "", password: "" };

/** A blank field of a stored login is not sent, which keeps its value. */
const loginPatch = (login: Login) => ({
  ...(login.username ? { username: login.username } : {}),
  ...(login.password ? { password: login.password } : {}),
});

function LoginFields({
  profile,
  login,
  disabled,
  onChange,
}: {
  profile: VPNProfile;
  login: Login;
  disabled: boolean;
  onChange: (login: Login) => void;
}) {
  const stored = t("Set (hidden) · leave blank to keep it");
  return (
    <>
      <TextField
        id="vpn-username"
        label={t("Username")}
        placeholder={profile.username_set ? stored : undefined}
        value={login.username}
        disabled={disabled}
        onValue={(username) => onChange({ ...login, username })}
      />
      <TextField
        id="vpn-password"
        type="password"
        label={t("Password")}
        placeholder={profile.password_set ? stored : undefined}
        value={login.password}
        disabled={disabled}
        onValue={(password) => onChange({ ...login, password })}
      />
    </>
  );
}

const problemText = (problem: NonNullable<ReturnType<typeof fileProblem>>) =>
  ({
    type: t("Choose a .conf or .ovpn file."),
    empty: t("The file is empty."),
    size: t("The file is too large: at most {size} KiB.", { size: maxVPNFileBytes / 1024 }),
  })[problem];

/** Uploads a WireGuard or OpenVPN file as a new profile. */
export function VPNUploadDialog({ onClose, onClosed, onSaved, onFailed }: DialogCalls) {
  const [file, setFile] = React.useState<File | null>(null);
  const [label, setLabel] = React.useState("");
  const [dns, setDNS] = React.useState("");
  const { saving, save } = useSave(onFailed);
  const problem = file && fileProblem(file);

  const choose = (next: File | null) => {
    // A label the user typed stays.
    if (next && (!label || (file && label === labelFromFile(file.name)))) setLabel(labelFromFile(next.name));
    setFile(next);
  };

  return (
    <FormDialog
      title={t("Upload a VPN file")}
      description={t("The file is stored encrypted and never shown again. Uploading it does not connect.")}
      submit={t("Upload")}
      saving={saving}
      valid={!!file && !problem && !!label.trim()}
      onClose={onClose}
      onClosed={onClosed}
      onSubmit={() =>
        void save(async () => {
          if (!file) return;
          // Read only now, so the content is never part of the state.
          onSaved(await api.vpnCreateProfile({ label: label.trim(), config: await file.text(), dns: dns.trim() }));
        })
      }
    >
      <div className="flex flex-col gap-1.5">
        <Label htmlFor="vpn-file">{t("WireGuard or OpenVPN file (.conf, .ovpn)")}</Label>
        <Input
          id="vpn-file"
          type="file"
          accept=".conf,.ovpn"
          disabled={saving}
          aria-invalid={!!problem}
          aria-describedby={problem ? "vpn-file-problem" : undefined}
          onChange={(e) => choose(e.target.files?.[0] ?? null)}
        />
        {problem && (
          <p id="vpn-file-problem" role="alert" className="text-destructive text-xs">
            {problemText(problem)}
          </p>
        )}
      </div>
      <TextField
        id="vpn-label"
        label={t("Label")}
        maxLength={maxVPNLabelLength}
        value={label}
        disabled={saving}
        onValue={setLabel}
      />
      <TextField
        id="vpn-dns"
        label={t("DNS servers")}
        hint={dnsHint()}
        value={dns}
        disabled={saving}
        onValue={setDNS}
      />
    </FormDialog>
  );
}

/** Changes a profile. The server takes only a new label while the profile is in use. */
export function VPNEditDialog({
  profile,
  active,
  onClose,
  onClosed,
  onSaved,
  onFailed,
}: DialogCalls & {
  profile: VPNProfile;
  active: boolean;
}) {
  const [label, setLabel] = React.useState(profile.label);
  const [dns, setDNS] = React.useState(profile.dns);
  const [login, setLogin] = React.useState(emptyLogin);
  const { saving, save } = useSave(onFailed);

  return (
    <FormDialog
      title={t("Edit VPN profile")}
      description={
        active
          ? t("This profile is in use: only its label can be changed. Disconnect first to change the rest.")
          : t("To replace the file, upload it as a new profile.")
      }
      submit={t("Save")}
      saving={saving}
      valid={!!label.trim()}
      onClose={onClose}
      onClosed={onClosed}
      onSubmit={() =>
        void save(async () => {
          const rest = active ? {} : { ...(dns === profile.dns ? {} : { dns: dns.trim() }), ...loginPatch(login) };
          onSaved(await api.vpnUpdateProfile(profile.id, { label: label.trim(), ...rest }));
        })
      }
    >
      <TextField
        id="vpn-label"
        label={t("Label")}
        maxLength={maxVPNLabelLength}
        value={label}
        disabled={saving}
        onValue={setLabel}
      />
      {!active && (
        <TextField
          id="vpn-dns"
          label={t("DNS servers")}
          hint={dnsHint()}
          value={dns}
          disabled={saving}
          onValue={setDNS}
        />
      )}
      {!active && profile.needs_login && (
        <LoginFields profile={profile} login={login} disabled={saving} onChange={setLogin} />
      )}
    </FormDialog>
  );
}

/** Asks for the login that the file of a profile needs. */
export function VPNLoginDialog({
  profile,
  submit,
  onClose,
  onClosed,
  onSaved,
  onFailed,
}: DialogCalls & {
  profile: VPNProfile;
  submit: string;
}) {
  const [login, setLogin] = React.useState(emptyLogin);
  const { saving, save } = useSave(onFailed);

  return (
    <FormDialog
      title={t("Login for {label}", { label: profile.label })}
      description={t(
        "This VPN file needs a user name and a password. They are stored encrypted and never shown again.",
      )}
      submit={submit}
      saving={saving}
      valid={(profile.username_set || !!login.username) && (profile.password_set || !!login.password)}
      onClose={onClose}
      onClosed={onClosed}
      onSubmit={() => void save(async () => onSaved(await api.vpnUpdateProfile(profile.id, loginPatch(login))))}
    >
      <LoginFields profile={profile} login={login} disabled={saving} onChange={setLogin} />
    </FormDialog>
  );
}
