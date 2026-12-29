"use client";

import * as React from "react";

import { ChevronDownIcon } from "lucide-react";

import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

// Settings cards used to carry 5–10 line explanations always open, which pushed the
// actual controls off the phone screen. Each card now shows title + current state +
// control; the full text sits behind "Details".
export function SettingsDescription({
  id,
  children,
}: {
  id?: string;
  children: React.ReactNode;
}) {
  const [open, setOpen] = React.useState(false);
  return (
    <Collapsible open={open} onOpenChange={setOpen}>
      <CollapsibleTrigger asChild>
        <button
          type="button"
          aria-expanded={open}
          aria-controls={id}
          className="inline-flex items-center gap-1 text-muted-foreground text-xs underline underline-offset-2 hover:text-foreground"
        >
          {open ? t("Hide details") : t("Details")}
          <ChevronDownIcon className={cn("size-3.5 transition-transform", open && "rotate-180")} />
        </button>
      </CollapsibleTrigger>
      <CollapsibleContent id={id} className="mt-2 space-y-1 text-muted-foreground text-xs [&_b]:font-semibold">
        {children}
      </CollapsibleContent>
    </Collapsible>
  );
}
