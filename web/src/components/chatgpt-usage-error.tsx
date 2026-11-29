import { t } from "@/i18n";

export const CHATGPT_USAGE_URL = "https://chatgpt.com/#settings/usage";
export function chatGPTUsageError(value?: string | null): "limit" | "unavailable" | null {
  if (value?.includes("subscription_sharing_usage_limit_exceeded")) return "limit";
  if (value?.includes("subscription_sharing_usage_unavailable")) return "unavailable";
  return null;
}

export function ChatGPTUsageError({ value }: { value?: string | null }) {
  const kind = chatGPTUsageError(value);
  if (!kind) return null;
  return <div className="my-2 rounded-md border border-amber-500/50 p-3 text-sm" role="status">
    <p className="font-medium">{kind === "limit" ? t("ChatGPT usage limit reached") : t("ChatGPT usage is temporarily unavailable")}</p>
    <p>{kind === "limit" ? t("Review your ChatGPT plan or this app’s limit in ChatGPT settings.") : t("ChatGPT could not check usage. Try again later; your connection is preserved.")}</p>
    <a className="underline" href={CHATGPT_USAGE_URL} target="_blank" rel="noreferrer">{t("Manage usage")}</a>
  </div>;
}
