"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { t } from "@/i18n";

const PRESETS = [
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0",
  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
  "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36",
];

// Sets the shared browser's User-Agent. It applies to open tabs from their next request.
export function UserAgentForm({
  current,
  disabled,
  onApply,
}: {
  current: string;
  disabled: boolean;
  onApply: (userAgent: string) => void;
}) {
  const [value, setValue] = React.useState(current);
  React.useEffect(() => setValue(current), [current]);

  return (
    <form
      className="flex flex-wrap items-center gap-2"
      onSubmit={(e) => {
        e.preventDefault();
        onApply(value.trim());
      }}
    >
      <Input
        className="h-8 min-w-56 flex-1 font-mono text-xs"
        list="user-agent-presets"
        maxLength={512}
        value={value}
        aria-label="User-Agent"
        placeholder={t("User-Agent (empty = browser default)")}
        onChange={(e) => setValue(e.target.value)}
      />
      <datalist id="user-agent-presets">
        {PRESETS.map((preset) => (
          <option key={preset} value={preset} />
        ))}
      </datalist>
      <Button type="submit" size="sm" variant="outline" className="h-8" disabled={disabled}>
        {t("Set User-Agent")}
      </Button>
      {current && (
        <Button type="button" size="sm" variant="ghost" className="h-8" disabled={disabled} onClick={() => onApply("")}>
          {t("Use default")}
        </Button>
      )}
    </form>
  );
}
