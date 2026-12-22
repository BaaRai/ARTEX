"use client";

import * as React from "react";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PlugZapIcon, SaveIcon } from "lucide-react";
import { toast } from "sonner";

import { ReadErrorNotice } from "@/components/read-error-notice";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { POLL, writeQueryData } from "@/lib/query/client";
import { queryKeys } from "@/lib/query/keys";
import { useReadState } from "@/lib/query/use-fresh-read";
import type { ChatBridge, ChatBridgeStatus } from "@/lib/types";

import { chatBridgePageReducer, initialChatBridgePageState } from "./_state/chat-bridge-page.reducer";

const KINDS = ["telegram", "discord"] as const;
type BridgeKind = (typeof KINDS)[number];
// How often the live status ("bot online") is refreshed while the page is open.
const STATUS_POLL_MS = 5000;

type SaveVariables = {
  kind: BridgeKind;
  payload: {
    enabled: boolean;
    config: Record<string, unknown>;
    allowed_chats: string[];
    allowed_users: string[];
    share_text: boolean;
  };
};

function parseIDs(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function StatusBadge({ status }: { status: ChatBridgeStatus }) {
  switch (status.state) {
    case "online":
      return <Badge>{t("Online")}</Badge>;
    case "connecting":
      return <Badge variant="secondary">{t("Connecting")}</Badge>;
    case "error":
      return <Badge variant="destructive">{t("Error")}</Badge>;
    default:
      return <Badge variant="outline">{t("Off")}</Badge>;
  }
}

export default function ChatBridgePage() {
  const [state, dispatch] = React.useReducer(chatBridgePageReducer, initialChatBridgePageState);
  const { form, loaded } = state;
  const [kind, setKind] = React.useState<BridgeKind>("telegram");
  // The form is loaded once per selected transport; the status refresh must
  // not overwrite what the operator is typing.
  const [loadedKind, setLoadedKind] = React.useState<BridgeKind | null>(null);
  // Save callbacks can run after a later render changed the selected transport.
  // Refs keep the current selection/loaded transport available to those callbacks.
  const kindRef = React.useRef(kind);
  kindRef.current = kind;
  const loadedKindRef = React.useRef(loadedKind);
  loadedKindRef.current = loadedKind;
  const discord = kind === "discord";

  const queryClient = useQueryClient();
  const bridges = useQuery({
    queryKey: queryKeys.chatBridges(),
    queryFn: api.chatBridges,
    refetchInterval: STATUS_POLL_MS,
    ...POLL,
  });
  const bridge = bridges.data?.find((x) => x.kind === kind);
  // A missed refresh is retried on the next tick; the status card keeps its last value.
  const bridgesSeen = useReadState(queryKeys.chatBridges(), { quietAfterSeen: true }).seen;

  React.useEffect(() => {
    if (bridgesSeen && bridges.data && loadedKind !== kind) {
      dispatch({ type: "formReset", bridge: bridges.data.find((x) => x.kind === kind) });
      setLoadedKind(kind);
    }
  }, [bridgesSeen, bridges.data, kind, loadedKind]);

  const storedToken = typeof bridge?.config.bot_token === "string" ? bridge.config.bot_token : "";
  let tokenPlaceholder = discord ? "MTk4… .G… .…" : "123456789:AA…";
  if (storedToken) {
    tokenPlaceholder = t("Stored ({hint}); leave empty to keep it", {
      hint: storedToken.replace(/^__masked__:?/, "") || "…",
    });
  }

  const save = useMutation({
    // The variables are a snapshot taken when Save is pressed: the mutation must
    // not read the form or selected transport from a later render.
    mutationFn: ({ kind: submittedKind, payload }: SaveVariables) => api.chatBridgeSave(submittedKind, payload),
    onSuccess: (saved, { kind: submittedKind }) => {
      const savedKind = saved.kind || submittedKind;
      void writeQueryData<ChatBridge[]>(queryClient, queryKeys.chatBridges(), (list = []) =>
        list.some((x) => x.kind === savedKind) ? list.map((x) => (x.kind === savedKind ? saved : x)) : [...list, saved],
      );
      // A late save must not reset or mark ready the form of another transport.
      if (kindRef.current === submittedKind && loadedKindRef.current === submittedKind) {
        dispatch({ type: "formReset", bridge: saved });
      }
      toast.success(t("Saved"));
    },
    onError: (e) => toast.error(t("Save failed: {error}", { error: e.message })),
  });

  const submitSave = () => {
    const config: Record<string, unknown> = { base_url: form.baseURL.trim() };
    // An empty token field keeps the stored token: the masked value tells the server "unchanged".
    config.bot_token = form.token.trim() || storedToken;
    save.mutate({
      kind,
      payload: {
        enabled: form.enabled,
        config,
        allowed_chats: parseIDs(form.chats),
        allowed_users: parseIDs(form.users),
        share_text: form.shareText,
      },
    });
  };

  const test = useMutation({
    mutationFn: () => api.chatBridgeTest(kind),
    onSuccess: (r) =>
      toast.success(t("Connected to @{bot} in {ms} ms", { bot: r.bot.username, ms: String(r.latency_ms) })),
    onError: (e) => toast.error(t("Connection test failed: {error}", { error: e.message })),
  });
  const saving = save.isPending;
  const testing = test.isPending;

  const statusKnown = bridges.data !== undefined;
  // The form belongs to the selected transport only once it was loaded for it;
  // a save must never write one transport's form into the other's row.
  const formReady = loaded && loadedKind === kind;
  const status: ChatBridgeStatus = bridge?.status ?? { state: "off" };
  const chats = parseIDs(form.chats);
  const chatCount = chats.length;
  // Telegram group and supergroup IDs are negative; private chats are the user's own positive ID.
  const groupAllowed = !discord && chats.some((id) => id.startsWith("-"));
  const userCount = parseIDs(form.users).length;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="font-semibold text-xl tracking-tight">{t("Chat bot")}</h1>
        <p className="text-muted-foreground text-sm">
          {t(
            "Talk to ARTEX from Telegram or Discord. Only the chats you allow below can use the bot; every other chat gets one refusal and is then ignored.",
          )}
        </p>
      </div>

      <Tabs
        value={kind}
        onValueChange={(v) => {
          if (!saving) setKind(v as BridgeKind);
        }}
      >
        <TabsList>
          <TabsTrigger value="telegram" disabled={saving}>
            Telegram
          </TabsTrigger>
          <TabsTrigger value="discord" disabled={saving}>
            Discord
          </TabsTrigger>
        </TabsList>
      </Tabs>

      <Card className="gap-3">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            {t("Status")}
            {statusKnown && <StatusBadge status={status} />}
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-1 text-sm">
          {!statusKnown &&
            (bridges.isError ? (
              <ReadErrorNotice error={bridges.error} onRetry={() => void bridges.refetch()} />
            ) : (
              <p className="text-muted-foreground">{t("Loading…")}</p>
            ))}
          {status.bot && (
            <p>
              {t("Bot")}: <span className="font-mono">{discord ? status.bot.username : `@${status.bot.username}`}</span>
            </p>
          )}
          {statusKnown && status.state === "off" && (
            <p className="text-muted-foreground">{t("The bot is off. Enter a token and switch it on.")}</p>
          )}
          {status.last_poll_at && (
            <p className="text-muted-foreground">
              {t("Last poll: {time}", { time: new Date(status.last_poll_at).toLocaleString(intlLocale) })}
            </p>
          )}
          {status.state === "error" && status.last_error && (
            <p className="break-words text-destructive">{status.last_error}</p>
          )}
        </CardContent>
      </Card>

      <Card className="gap-3">
        <CardHeader>
          <CardTitle className="text-base">{discord ? "Discord" : "Telegram"}</CardTitle>
        </CardHeader>
        <CardContent className="grid gap-5">
          <div className="flex items-center gap-3">
            <Switch
              id="cb-enabled"
              checked={form.enabled}
              disabled={!formReady}
              onCheckedChange={(v) => dispatch({ type: "formChanged", patch: { enabled: v } })}
            />
            <Label htmlFor="cb-enabled">{t("Enabled")}</Label>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="cb-token">{t("Bot token")}</Label>
            <Input
              id="cb-token"
              type="password"
              autoComplete="off"
              placeholder={tokenPlaceholder}
              value={form.token}
              onChange={(e) => dispatch({ type: "formChanged", patch: { token: e.target.value } })}
            />
            <p className="text-muted-foreground text-xs">
              {discord
                ? t(
                    "Create a bot in the Discord developer portal and paste its token. Enable the Message Content intent so the bot can read commands in server channels.",
                  )
                : t(
                    "Create a bot with @BotFather and paste its token. Give ARTEX its own bot: a token used by another poller or a webhook cannot be shared.",
                  )}
            </p>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="cb-chats">{discord ? t("Allowed channel IDs") : t("Allowed chat IDs")}</Label>
            <Textarea
              id="cb-chats"
              rows={4}
              className="font-mono"
              placeholder={discord ? "123456789012345678" : "123456789\n-1001234567890"}
              value={form.chats}
              onChange={(e) => dispatch({ type: "formChanged", patch: { chats: e.target.value } })}
            />
            <p className="text-muted-foreground text-xs">
              {discord
                ? t(
                    "One per line. These are channel IDs, not server IDs. To find one, message the bot from that DM or server channel: its refusal names the channel ID. In a server, only the allowed users below can use it.",
                  )
                : t(
                    "One per line. To find a chat ID, message the bot from that chat: its refusal names the chat ID. In a group, only the allowed users below can use the bot.",
                  )}
            </p>
            {form.enabled && chatCount === 0 && (
              <p className="text-amber-600 text-xs dark:text-amber-400">
                {t(
                  "No chat is allowed yet: the bot refuses every chat and replies with its chat ID. Add your chat ID here to start using it.",
                )}
              </p>
            )}
          </div>

          <div className="grid gap-2">
            <Label htmlFor="cb-users">
              {discord ? t("Allowed user IDs (servers)") : t("Allowed user IDs (groups)")}
            </Label>
            <Textarea
              id="cb-users"
              rows={3}
              className="font-mono"
              placeholder={discord ? "123456789012345678" : "123456789"}
              value={form.users}
              onChange={(e) => dispatch({ type: "formChanged", patch: { users: e.target.value } })}
            />
            <p className="text-muted-foreground text-xs">
              {discord
                ? t(
                    "One per line. Needed for server channels: these users can give the bot commands in every allowed server channel. A DM channel is private and needs no entry. Every member of an allowed server channel still sees what the bot sends there.",
                  )
                : t(
                    "One per line. Needed only for groups: these users can give the bot commands in every allowed group. Every member of an allowed group still sees what the bot sends there. A member who is refused gets their user ID in the refusal.",
                  )}
            </p>
            {form.enabled && groupAllowed && userCount === 0 && (
              <p className="text-amber-600 text-xs dark:text-amber-400">
                {t("A group is allowed but no user is: the bot refuses every member of that group.")}
              </p>
            )}
          </div>

          <div className="grid gap-2">
            <div className="flex items-center gap-3">
              <Switch
                id="cb-share"
                checked={form.shareText}
                disabled={!formReady}
                onCheckedChange={(v) => dispatch({ type: "formChanged", patch: { shareText: v } })}
              />
              <Label htmlFor="cb-share">{t("Send text excerpts")}</Label>
            </div>
            <p className="text-muted-foreground text-xs">
              {t(
                "Off: answers of the main agent are announced with a link, and unnamed tasks are listed as (unnamed). On: the bot also sends filtered excerpts of what agents and operators wrote. The filter masks common credential shapes but cannot catch every one.",
              )}
            </p>
          </div>

          <div className="grid gap-2">
            <Label htmlFor="cb-base">{t("API URL (optional)")}</Label>
            <Input
              id="cb-base"
              placeholder={discord ? "https://discord.com/api/v10" : "https://api.telegram.org"}
              value={form.baseURL}
              onChange={(e) => dispatch({ type: "formChanged", patch: { baseURL: e.target.value } })}
            />
            <p className="text-muted-foreground text-xs">
              {t("Only for a relay or a compatible API server. Changing it requires entering the token again.")}
            </p>
          </div>

          <div className="flex flex-wrap gap-2">
            <Button onClick={submitSave} disabled={!formReady || saving}>
              <SaveIcon />
              {saving ? t("Saving…") : t("Save")}
            </Button>
            <Button variant="outline" onClick={() => test.mutate()} disabled={!bridge?.configured || testing}>
              <PlugZapIcon />
              {testing ? t("Testing…") : t("Test connection")}
            </Button>
          </div>
          <p className="text-muted-foreground text-xs">
            {t(
              "Commands: /tasks, /task <id>, /pause, /resume, /findings. Any other message goes to the main agent of the chat's selected task, in the same conversation as the web chat, and the chat is told when it answers.",
            )}
          </p>
          <p className="text-muted-foreground text-xs">
            {t(
              "Approval requests of a chat's selected task are sent there with Allow and Block buttons. Each button works once, only in that chat, and expires after 30 minutes.",
            )}
          </p>
          <p className="text-muted-foreground text-xs">
            {discord
              ? t(
                  "The bot keeps an outbound gateway connection, so ARTEX opens no inbound port. In servers, the Message Content intent must be enabled for the bot to read commands. By default, messages contain summaries and links, not evidence bodies or credentials. Text excerpts are filtered, but no filter catches every secret.",
                )
              : t(
                  "The bot uses long polling, so ARTEX opens no inbound port. Messages it sends contain summaries and links, never evidence bodies or credentials.",
                )}{" "}
            {t("Links use the Link-back URL from the notification settings.")}
          </p>
        </CardContent>
      </Card>
    </div>
  );
}
