"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

import { BugIcon, HomeIcon, ListChecksIcon, MenuIcon, MessageSquareIcon } from "lucide-react";

import { useSidebar } from "@/components/ui/sidebar";
import { t } from "@/i18n";
import { cn } from "@/lib/utils";

const DESTINATIONS = [
  { href: "/dashboard", label: "Home", icon: HomeIcon, match: (p: string) => p === "/dashboard" },
  {
    href: "/function/tasks",
    label: "Tasks",
    icon: ListChecksIcon,
    match: (p: string) => p.startsWith("/function/tasks"),
  },
  {
    href: "/function/findings",
    label: "Findings",
    icon: BugIcon,
    match: (p: string) => p.startsWith("/function/findings"),
  },
  { href: "/chat", label: "Chat", icon: MessageSquareIcon, match: (p: string) => p.startsWith("/chat") },
];

// Phone bottom bar: the four jobs that matter away from the desk (status, tasks,
// findings/approvals, agent chat) plus "More", which opens the existing mobile
// sidebar sheet with every other route. Active state is a pill + weight, not color
// alone; targets are 56px tall. Hidden from md up.
export function MobileNav() {
  const raw = usePathname() ?? "/";
  const pathname = raw.replace(/\/+$/, "") || "/";
  const { setOpenMobile } = useSidebar();

  const itemClass = (active: boolean) =>
    cn(
      "flex flex-1 flex-col items-center justify-center gap-0.5 text-[11px]",
      active ? "font-semibold text-foreground" : "font-medium text-muted-foreground",
    );
  const pillClass = (active: boolean) =>
    cn("flex h-7 w-12 items-center justify-center rounded-full", active && "bg-muted");

  return (
    <nav
      aria-label={t("Primary navigation")}
      className="fixed inset-x-0 bottom-0 z-40 flex h-[calc(3.5rem+env(safe-area-inset-bottom))] items-stretch border-t bg-background/95 pb-[env(safe-area-inset-bottom)] backdrop-blur md:hidden"
    >
      {DESTINATIONS.map((d) => {
        const Icon = d.icon;
        const active = d.match(pathname);
        return (
          <Link
            key={d.href}
            href={d.href}
            aria-current={active ? "page" : undefined}
            className={itemClass(active)}
          >
            <span className={pillClass(active)}>
              <Icon className="size-5" />
            </span>
            {t(d.label)}
          </Link>
        );
      })}
      <button type="button" onClick={() => setOpenMobile(true)} className={itemClass(false)}>
        <span className={pillClass(false)}>
          <MenuIcon className="size-5" />
        </span>
        {t("More")}
      </button>
    </nav>
  );
}
