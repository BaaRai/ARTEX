"use client";

import * as React from "react";

import { useIsMutating, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDownIcon, ShieldIcon, TriangleAlertIcon, UploadIcon } from "lucide-react";
import { toast } from "sonner";

import { vpnVerdicts } from "@/app/(main)/_components/vpn-badge";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { formatShortDateTime } from "@/lib/format";
import { POLL, refreshQueries, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import type { VPNOptions, VPNProfile, VPNStatus } from "@/lib/types";
import { cn } from "@/lib/utils";

import { beginProxyWrite, globalProxyMutationKey, refreshProxyViews } from "./_state/proxy-views";
import { refreshVPNViews, useVPNStatus } from "./_state/use-vpn-status";
import {
  awaitsRunner,
  badgeFor,
  exposes,
  formatDuration,
  loginMissing,
  overlapTracker,
  type StatusRead,
  type VPNVerdict,
  vpnVerdict,
} from "./_state/vpn";
import { VPNEditDialog, VPNLoginDialog, VPNUploadDialog } from "./vpn-dialogs";
import { VPNGraph } from "./vpn-graph";

const cardPollMs = 1_000;
/** The running changes of the VPN that answer with a status. */
const changes = overlapTracker();
const tokenCommand = "openssl rand -hex 32";
const setupCommand = "docker compose --profile vpn up -d";

const kindLabels = { wireguard: "WireGuard", openvpn: "OpenVPN" } as const;

const stateLabels = {
  disconnected: t("Disconnected"),
  connecting: t("Connecting"),
  connected: t("Connected"),
  reconnecting: t("Reconnecting"),
  error: t("Error"),
} as const;

const errMsg = (e: unknown) => (e instanceof Error ? e.message : String(e));

/** One sentence about where the traffic goes now. */
function routeText(status: VPNStatus, verdict: VPNVerdict): string {
  if (verdict === "unknown") {
    return t("The status could not be read, so it is not known whether your real IP is hidden.");
  }
  if (verdict === "protected") return t("Traffic to targets goes through the VPN: they do not see your real IP.");
  if (verdict === "blocked") {
    return !status.profile && status.options.lockdown
      ? t("Lockdown blocks traffic until a VPN is connected.")
      : t("Traffic is blocked until the VPN is connected.");
  }
  if (verdict === "waiting") {
    return t(
      "The task runner has not confirmed the VPN yet. Until then, commands that are already running may still use the old route and show your real IP.",
    );
  }
  if (status.route === "vpn" && status.state !== "connected") {
    return t("Commands on this host can use your real IP. Other traffic is blocked until the VPN is connected.");
  }
  if (status.route === "vpn")
    return t("The VPN is connected, but some traffic may go around it and show your real IP.");
  if (status.route === "proxy") {
    return t(
      "Traffic goes through the global proxy, not through the VPN. Commands in the sandbox and the automatic checks of new assets can still use your real IP. So can web search, unless its own egress proxy is set.",
    );
  }
  return t("Traffic uses your real IP.");
}

/** What turning the kill switch off means now. */
function killSwitchText(status: VPNStatus | undefined): string {
  if (status && exposes(status, { kill_switch: false })) {
    return t("The VPN is down now. Traffic will use your real IP.");
  }
  if (status?.options.lockdown) return t("Lockdown stays on: traffic is still blocked when the VPN drops.");
  return t("When the VPN drops, traffic goes out directly and shows your real IP.");
}

/** Whether the element is on the screen. */
function useInView(ref: React.RefObject<HTMLElement | null>): boolean {
  const [inView, setInView] = React.useState(false);
  React.useEffect(() => {
    if (!ref.current) return;
    const observer = new IntersectionObserver((entries) => setInView(entries.at(-1)?.isIntersecting ?? false));
    observer.observe(ref.current);
    return () => observer.disconnect();
  }, [ref]);
  return inView;
}

function Notice({ tone, children }: { tone: "warning" | "error"; children: React.ReactNode }) {
  return (
    <p
      role="alert"
      className={cn(
        "flex gap-2 rounded-md border px-3 py-2 text-xs [overflow-wrap:anywhere]",
        tone === "error"
          ? "border-destructive/40 bg-destructive/10 text-destructive"
          : "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300",
      )}
    >
      <TriangleAlertIcon aria-hidden className="mt-0.5 size-3.5 shrink-0" />
      <span>{children}</span>
    </p>
  );
}

function StatusPanel({ status, read }: { status: VPNStatus; read: StatusRead }) {
  const current = read === "current";
  const verdict = vpnVerdict(status, read);
  const { label, icon: Icon, className } = vpnVerdicts[verdict];
  const connected = current && status.state === "connected";
  // Both times come from the server, so a wrong clock here does not matter.
  const last = status.samples.at(-1);
  const duration = connected && status.since && last ? formatDuration(last.t - Date.parse(status.since)) : "";
  const details = [
    { name: t("Exit IP"), value: status.exit_ip || t("Not known yet") },
    { name: t("Tunnel IP"), value: status.tunnel_ips.join(", ") || "—" },
    { name: t("Server"), value: status.server || "—" },
  ];

  return (
    <div className={cn("flex flex-col gap-3 rounded-md border p-3", className)}>
      <div className="flex gap-3">
        <Icon aria-hidden className="mt-0.5 size-5 shrink-0" />
        <div className="flex min-w-0 flex-col gap-1">
          <p role="status" className="font-semibold text-sm">
            {label}
          </p>
          <p className="text-foreground text-sm">{routeText(status, verdict)}</p>
        </div>
      </div>
      {current && (
        <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1 text-foreground text-sm">
          <span className="font-medium">{stateLabels[status.state]}</span>
          {status.profile && (
            <span className="min-w-0 break-words">
              {status.profile.label} ({kindLabels[status.profile.kind]})
            </span>
          )}
          {duration && <span className="font-mono tabular-nums">{duration}</span>}
        </div>
      )}
      {connected && (
        <dl className="flex flex-wrap gap-x-6 gap-y-1 text-foreground text-sm">
          {details.map(({ name, value }) => (
            <div key={name} className="flex min-w-0 flex-wrap gap-x-2">
              <dt className="text-muted-foreground">{name}</dt>
              <dd className="min-w-0 break-all font-mono">{value}</dd>
            </div>
          ))}
        </dl>
      )}
    </div>
  );
}

function OptionSwitch({
  id,
  label,
  notes,
  checked,
  disabled,
  onChange,
}: {
  id: string;
  label: string;
  notes: string[];
  checked: boolean;
  disabled: boolean;
  onChange: (on: boolean) => void;
}) {
  return (
    <div className="flex items-start justify-between gap-4">
      <div className="flex min-w-0 flex-col gap-1">
        <Label htmlFor={id} className="font-normal text-sm">
          {label}
        </Label>
        <div id={`${id}-notes`} className="text-muted-foreground text-xs">
          {notes.map((note) => (
            <p key={note}>{note}</p>
          ))}
        </div>
      </div>
      <Switch
        id={id}
        aria-describedby={`${id}-notes`}
        checked={checked}
        disabled={disabled}
        onCheckedChange={onChange}
      />
    </div>
  );
}

const rowLabelId = (id: number) => `vpn-profile-${id}`;

/** A button in the row of a profile. Its accessible name is its text and the label of the profile. */
function RowButton({
  row,
  action,
  ...props
}: { row: number; action: "connect" | "disconnect" | "edit" | "delete" } & React.ComponentProps<typeof Button>) {
  const id = `${rowLabelId(row)}-${action}`;
  return <Button id={id} aria-labelledby={`${id} ${rowLabelId(row)}`} size="sm" variant="outline" {...props} />;
}

type Open =
  | { kind: "upload" }
  | { kind: "edit"; profile: VPNProfile }
  | { kind: "login"; profile: VPNProfile; connect: boolean }
  | null;

type Confirm = { kind: "disconnect" | "kill_switch" | "lockdown" } | { kind: "delete"; profile: VPNProfile } | null;

/**
 * VPNCard controls the built-in VPN: one WireGuard or OpenVPN profile for all
 * traffic. What it shows comes from the status of the server only. A successful
 * Connect means that the server accepted it, not that the tunnel is up, so no
 * toast reports it.
 */
export function VPNCard() {
  const queryClient = useQueryClient();
  const card = React.useRef<HTMLDivElement>(null);
  const { status, read } = useVPNStatus(useInView(card) && cardPollMs);
  const current = read === "current";
  const profilesQuery = useQuery({ queryKey: queryKeys.vpnProfiles(), queryFn: api.vpnProfiles, ...POLL });
  const [open, setOpenState] = React.useState<Open>(null);
  const [confirm, setConfirm] = React.useState<Confirm>(null);

  // The dialogs have no trigger that could take the focus back. One dialog can open
  // the next: the focus returns to the button that opened the first.
  const opener = React.useRef<Element | null>(null);
  const dialogOpen = React.useRef(false);
  const setOpen = (next: Open) => {
    if (next && !dialogOpen.current) opener.current = document.activeElement;
    dialogOpen.current = !!next;
    setOpenState(next);
  };
  const returnFocus = () => {
    if (!dialogOpen.current && opener.current instanceof HTMLElement) opener.current.focus();
  };

  const showStatus = (s: VPNStatus) => writeQueryData<VPNStatus>(queryClient, queryKeys.vpnStatus(), s);
  const reloadProfiles = () => refreshQueries(queryClient, { queryKey: queryKeys.vpnProfiles() });
  const reload = () => refreshVPNViews(queryClient);
  const readAt = () => queryClient.getQueryState(queryKeys.vpnStatus())?.dataUpdatedAt ?? 0;
  const startChange = () => changes.start(readAt());
  const answered = (s: VPNStatus) => (changes.end(readAt()) ? reload() : showStatus(s));
  const failedWith = (message: (error: string) => string) => (e: Error) => {
    toast.error(message(errMsg(e)));
    reload();
  };
  const changeFailed = (message: (error: string) => string) => (e: Error) => {
    changes.end(readAt());
    failedWith(message)(e);
  };

  // Connecting clears the global proxy and the pool selection, so it is one of the
  // writes that take turns under this key.
  const connect = useMutation({
    mutationKey: globalProxyMutationKey,
    mutationFn: (id: number) => api.vpnConnect(id),
    onMutate: () => {
      startChange();
      beginProxyWrite(queryClient);
    },
    onSuccess: answered,
    onError: changeFailed((error) => t("Connect failed: {error}", { error })),
    onSettled: () => refreshProxyViews(queryClient),
  });
  const proxyBusy = useIsMutating({ mutationKey: globalProxyMutationKey }) > 0;
  const startConnect = (id: number) => {
    if (queryClient.isMutating({ mutationKey: globalProxyMutationKey }) === 0) connect.mutate(id);
    else
      toast.error(
        t("Not connected: another change of the proxy or the VPN is still running. Try again when it is done."),
      );
  };

  // Not held up by a Connect that still runs: it is the way out.
  const disconnect = useMutation({
    mutationFn: api.vpnDisconnect,
    onMutate: startChange,
    onSuccess: answered,
    onError: changeFailed((error) => t("Disconnect failed: {error}", { error })),
  });

  const options = useMutation({
    mutationFn: (change: Partial<VPNOptions>) => api.vpnSetOptions(change),
    onMutate: startChange,
    onSuccess: answered,
    onError: changeFailed((error) => t("Save failed: {error}", { error })),
  });

  const remove = useMutation({
    mutationFn: (p: VPNProfile) => api.vpnDeleteProfile(p.id),
    onSuccess: (_, p) => {
      toast.success(t("Deleted {label}", { label: p.label }));
      void reloadProfiles();
    },
    onError: failedWith((error) => t("Delete failed: {error}", { error })),
  });

  const verdict = status && badgeFor(status);
  const available = !!status?.available;
  // Without the VPN container the controls stay while they matter: they are the way
  // out of a blocked state.
  const controls = !!verdict && verdict !== "hidden";
  const profiles = profilesQuery.data ?? [];
  // The status is newer than the list.
  const activeId = status ? status.profile?.id : profiles.find((p) => p.active)?.id;
  // The profile in use has its row, with Disconnect, also when the list could not be read.
  const missing = status?.profile && !profiles.some((p) => p.id === status.profile?.id) ? status.profile : null;

  const confirmDisconnect = () => {
    // Without a dialog only if Lockdown is on for certain: an old answer is not enough.
    const blocks = current && status ? status.options.lockdown : false;
    if (blocks) disconnect.mutate();
    else setConfirm({ kind: "disconnect" });
  };
  const change = (key: keyof VPNOptions, on: boolean) => {
    if (!on && (key === "kill_switch" || key === "lockdown")) setConfirm({ kind: key });
    else options.mutate({ [key]: on });
  };
  const connectProfile = (p: VPNProfile) => {
    if (loginMissing(p)) setOpen({ kind: "login", profile: p, connect: true });
    else startConnect(p.id);
  };

  const uploaded = (p: VPNProfile) => {
    void reloadProfiles();
    toast.success(t("Added {label}", { label: p.label }));
    setOpen(loginMissing(p) ? { kind: "login", profile: p, connect: false } : null);
  };
  const saved = (p: VPNProfile) => {
    void reloadProfiles();
    if (open?.kind === "login" && open.connect) startConnect(p.id);
    else toast.success(t("Saved {label}", { label: p.label }));
    setOpen(null);
  };

  const optionRows =
    status && controls
      ? ([
          {
            key: "kill_switch",
            label: t("Kill switch"),
            notes: [t("Blocks traffic when the VPN drops, until it is back or you disconnect.")],
          },
          {
            key: "lockdown",
            label: t("Lockdown"),
            notes: [t("Blocks traffic whenever no VPN is connected, also after a disconnect or a restart.")],
          },
          {
            key: "llm",
            label: t("LLM through VPN"),
            notes: [t("While off, their services can see your real IP.")],
          },
          {
            key: "services",
            label: t("Notifications and updates through VPN"),
            notes: [
              t("While off, their services can see your real IP."),
              ...(status.options.services ? [t("Alerts cannot reach you while the VPN is down.")] : []),
            ],
          },
        ] as const)
      : [];

  return (
    <Card id="vpn" ref={card} className="scroll-mt-16">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base">
          <ShieldIcon className="size-4" />
          VPN
        </CardTitle>
        <CardDescription>
          {t(
            "Sends the traffic of all tasks through a WireGuard or OpenVPN file. Only TCP and DNS go through it: UDP scans and ping do not work. Connecting clears the global proxy.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        {status && <StatusPanel status={status} read={read} />}
        {!status && read === "loading" && <Skeleton className="h-20 w-full" />}
        {!status && read === "failed" && (
          <Notice tone="error">
            {t("The status could not be read, so it is not known whether your real IP is hidden.")}
          </Notice>
        )}
        {current && status?.error && <Notice tone={awaitsRunner(status) ? "warning" : "error"}>{status.error}</Notice>}
        {status && !available && (
          <div className="flex flex-col gap-2 text-sm">
            <Notice tone="warning">{status.unavailable_reason}</Notice>
            {status.unavailable_code === "token_missing" && (
              <>
                <p className="text-muted-foreground">
                  {t(
                    "To set up the VPN, save a token as ARTEX_VPN_TOKEN in the .env file on the server. This command prints one:",
                  )}
                </p>
                <code className="select-all rounded-md bg-muted px-3 py-2 font-mono text-xs [overflow-wrap:anywhere]">
                  {tokenCommand}
                </code>
                <p className="text-muted-foreground">{t("Then start the containers:")}</p>
                <code className="select-all rounded-md bg-muted px-3 py-2 font-mono text-xs [overflow-wrap:anywhere]">
                  {setupCommand}
                </code>
              </>
            )}
          </div>
        )}
        {status && controls && !status.enforced && (
          <Notice tone="warning">
            {t(
              "Commands run on this host and can go around the VPN, because ARTEX_SANDBOX is not set to required. Lockdown is not available.",
            )}
          </Notice>
        )}

        {status && current && status.profile && <VPNGraph status={status} />}

        {status && optionRows.length > 0 && (
          <div className="grid gap-x-8 gap-y-4 border-t pt-4 md:grid-cols-2">
            {optionRows.map(({ key, label, notes }) => (
              <OptionSwitch
                key={key}
                id={`vpn-${key.replace("_", "-")}`}
                label={label}
                notes={[...notes]}
                checked={status.options[key]}
                disabled={
                  !current ||
                  options.isPending ||
                  // It can always be turned off: that is the way out of a block.
                  (key === "lockdown" && !status.options.lockdown && !(status.enforced && available))
                }
                onChange={(on) => change(key, on)}
              />
            ))}
          </div>
        )}

        {(controls || profiles.length > 0) && (
          <div className="flex flex-col gap-3 border-t pt-4">
            <div className="flex items-center justify-between gap-4">
              <span className="font-medium text-sm">{t("Profiles")}</span>
              <Button size="sm" variant="outline" disabled={!available} onClick={() => setOpen({ kind: "upload" })}>
                <UploadIcon data-icon="inline-start" />
                {t("Upload")}
              </Button>
            </div>
            {profilesQuery.isError && (
              <p role="alert" className="text-destructive text-xs">
                {t("Failed to load the VPN profiles: {error}", { error: errMsg(profilesQuery.error) })}
              </p>
            )}
            {profiles.length > 0 || missing ? (
              <ul aria-label={t("VPN profiles")} className="flex flex-col divide-y rounded-md border">
                {[...(missing ? [missing] : []), ...profiles].map((p) => {
                  const active = p.id === activeId;
                  const full = profiles.find((x) => x.id === p.id);
                  return (
                    <li key={p.id} className="flex flex-wrap items-center justify-between gap-2 p-3">
                      <span className="min-w-0 break-words text-sm">
                        <span id={rowLabelId(p.id)} className="font-medium">
                          {p.label}
                        </span>
                        <span className="text-muted-foreground"> · {kindLabels[p.kind]}</span>
                      </span>
                      <div className="flex flex-wrap gap-1">
                        {active && (
                          <RowButton
                            row={p.id}
                            action="disconnect"
                            disabled={disconnect.isPending}
                            onClick={confirmDisconnect}
                          >
                            {t("Disconnect")}
                          </RowButton>
                        )}
                        {/* The server does not try a refused file again by itself. */}
                        {full && (!active || status?.state === "error") && (
                          <RowButton
                            row={p.id}
                            action="connect"
                            disabled={!available || proxyBusy}
                            onClick={() => connectProfile(full)}
                          >
                            {active ? t("Try again") : t("Connect")}
                          </RowButton>
                        )}
                        {full && (
                          <RowButton
                            row={p.id}
                            action="edit"
                            variant="ghost"
                            onClick={() => setOpen({ kind: "edit", profile: full })}
                          >
                            {t("Edit")}
                          </RowButton>
                        )}
                        {full && !active && (
                          <RowButton
                            row={p.id}
                            action="delete"
                            variant="ghost"
                            disabled={remove.isPending}
                            onClick={() => setConfirm({ kind: "delete", profile: full })}
                          >
                            {t("Delete")}
                          </RowButton>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            ) : (
              profilesQuery.isSuccess && (
                <p className="text-muted-foreground text-sm">
                  {t("No VPN profiles yet. Upload a WireGuard or OpenVPN file.")}
                </p>
              )
            )}
          </div>
        )}

        {status && status.log.length > 0 && (
          <Collapsible className="border-t pt-2">
            <CollapsibleTrigger asChild>
              <Button variant="ghost" size="sm" className="group -ms-2">
                <ChevronDownIcon
                  data-icon="inline-start"
                  className="transition-transform group-data-[state=open]:rotate-180"
                />
                {t("Connection log")}
              </Button>
            </CollapsibleTrigger>
            <CollapsibleContent>
              <pre className="mt-2 max-h-60 overflow-y-auto whitespace-pre-wrap rounded-md bg-muted p-3 font-mono text-xs [overflow-wrap:anywhere]">
                {status.log
                  .toReversed()
                  .map((line) => `${formatShortDateTime(line.at)}  ${line.text}`)
                  .join("\n")}
              </pre>
            </CollapsibleContent>
          </Collapsible>
        )}
      </CardContent>

      {open?.kind === "upload" && (
        <VPNUploadDialog onClose={() => setOpen(null)} onClosed={returnFocus} onSaved={uploaded} onFailed={reload} />
      )}
      {open?.kind === "edit" && (
        <VPNEditDialog
          profile={open.profile}
          active={open.profile.id === activeId}
          onClose={() => setOpen(null)}
          onClosed={returnFocus}
          onSaved={saved}
          onFailed={reload}
        />
      )}
      {open?.kind === "login" && (
        <VPNLoginDialog
          profile={open.profile}
          submit={open.connect ? t("Save and connect") : t("Save")}
          onClose={() => setOpen(null)}
          onClosed={returnFocus}
          onSaved={saved}
          onFailed={reload}
        />
      )}

      <AlertDialog open={!!confirm} onOpenChange={(next) => !next && setConfirm(null)}>
        <AlertDialogContent>
          {confirm?.kind === "disconnect" && (
            <ConfirmBody
              title={t("Disconnect the VPN?")}
              text={t("Traffic will use your real IP.")}
              action={t("Disconnect")}
              onConfirm={() => disconnect.mutate()}
            />
          )}
          {confirm?.kind === "kill_switch" && (
            <ConfirmBody
              title={t("Turn off the kill switch?")}
              text={killSwitchText(status)}
              action={t("Turn off")}
              onConfirm={() => options.mutate({ kill_switch: false })}
            />
          )}
          {confirm?.kind === "lockdown" && (
            <ConfirmBody
              title={t("Turn off Lockdown?")}
              text={
                status && exposes(status, { lockdown: false })
                  ? t("Traffic will use your real IP.")
                  : t("Traffic can use your real IP whenever no VPN is connected.")
              }
              action={t("Turn off")}
              onConfirm={() => options.mutate({ lockdown: false })}
            />
          )}
          {confirm?.kind === "delete" && (
            <ConfirmBody
              title={t("Delete {label}?", { label: confirm.profile.label })}
              text={t("This action cannot be undone.")}
              action={t("Delete")}
              onConfirm={() => remove.mutate(confirm.profile)}
            />
          )}
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}

function ConfirmBody({
  title,
  text,
  action,
  onConfirm,
}: {
  title: string;
  text: string;
  action: string;
  onConfirm: () => void;
}) {
  return (
    <>
      <AlertDialogHeader>
        <AlertDialogTitle>{title}</AlertDialogTitle>
        <AlertDialogDescription>{text}</AlertDialogDescription>
      </AlertDialogHeader>
      <AlertDialogFooter>
        <AlertDialogCancel>{t("Cancel")}</AlertDialogCancel>
        <AlertDialogAction onClick={onConfirm}>{action}</AlertDialogAction>
      </AlertDialogFooter>
    </>
  );
}
