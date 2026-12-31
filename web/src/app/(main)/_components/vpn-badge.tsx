"use client";

import Link from "next/link";

import {
  type LucideIcon,
  ShieldAlertIcon,
  ShieldBanIcon,
  ShieldCheckIcon,
  ShieldEllipsisIcon,
  ShieldQuestionMarkIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

import { useVPNStatus } from "../system/settings/_state/use-vpn-status";
import { badgeFor, type VPNVerdict, vpnVerdict } from "../system/settings/_state/vpn";

const badgePollMs = 10_000;

// Each verdict has its own icon and word, so none depends on its color.
export const vpnVerdicts: Record<VPNVerdict, { label: string; icon: LucideIcon; className: string }> = {
  protected: {
    label: t("Protected"),
    icon: ShieldCheckIcon,
    className: "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400",
  },
  blocked: {
    label: t("Traffic blocked"),
    icon: ShieldBanIcon,
    className: "border-amber-500/40 bg-amber-500/10 text-amber-800 dark:text-amber-300",
  },
  unprotected: {
    label: t("Not protected"),
    icon: ShieldAlertIcon,
    className: "border-destructive/40 bg-destructive/10 text-destructive",
  },
  waiting: {
    label: t("Waiting for confirmation"),
    icon: ShieldEllipsisIcon,
    className: "border-dashed border-foreground/40 bg-muted text-foreground",
  },
  unknown: {
    label: t("Status unknown"),
    icon: ShieldQuestionMarkIcon,
    className: "border-dashed border-foreground/40 bg-muted text-foreground",
  },
};

/**
 * The header badge: whether the VPN hides the real IP now. Links to the VPN card.
 * compact leaves only the icon on a phone, for a header with little room.
 */
export function VPNBadge({ compact = false }: { compact?: boolean }) {
  const { status, read } = useVPNStatus(badgePollMs);
  // Without the feature there is nothing to tell, also when a later poll fails.
  if (status ? badgeFor(status) === "hidden" : read === "loading") return null;
  const { label, icon: Icon, className } = vpnVerdicts[vpnVerdict(status, read)];
  return (
    <span role="status" className={compact ? "shrink-0" : "min-w-0"}>
      <Badge asChild variant="outline" className={cn("h-6 max-w-full shrink", className)}>
        <Link prefetch={false} href="/system/settings#vpn" title={t("VPN: {state}", { state: label })}>
          <Icon aria-hidden data-icon="inline-start" />
          <span className={compact ? "max-sm:sr-only" : "truncate"}>{t("VPN: {state}", { state: label })}</span>
        </Link>
      </Badge>
    </span>
  );
}
