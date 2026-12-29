import type { ComponentType, ReactNode, SVGProps } from "react";

import { cn } from "@/lib/utils";

interface PageHeaderProps {
  /** Optional leading icon (a lucide icon component), shown before the title. */
  icon?: ComponentType<SVGProps<SVGSVGElement>>;
  /** The page title. Rendered as the single `<h1>` for the page. */
  title: ReactNode;
  /** Optional supporting line shown under the title. */
  description?: ReactNode;
  /** Optional actions (buttons, toggles) aligned to the end of the header row. */
  actions?: ReactNode;
  className?: string;
}

/**
 * Standard page header: one `<h1>` at the shared title size, an optional leading
 * icon, an optional description and trailing actions. Pages should use this
 * instead of hand-rolling a heading, so the title scale and spacing stay
 * consistent across the app.
 */
export function PageHeader({ icon: Icon, title, description, actions, className }: PageHeaderProps) {
  return (
    <div className={cn("flex items-start justify-between gap-4", className)}>
      <div className="flex items-start gap-2.5">
        {Icon != null ? <Icon className="mt-0.5 size-5 shrink-0" /> : null}
        <div className="space-y-0.5">
          <h1 className="font-semibold text-xl tracking-tight">{title}</h1>
          {description != null ? <p className="text-muted-foreground text-sm">{description}</p> : null}
        </div>
      </div>
      {actions != null ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </div>
  );
}
