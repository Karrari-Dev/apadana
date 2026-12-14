"use client";

import { useState } from "react";
import { toast } from "sonner";
import { useQueryClient } from "@tanstack/react-query";
import { LogOut, Menu, User } from "lucide-react";
import { HealthAlertDot } from "@/components/layout/health-alert-dot";
import { ThemeToggle } from "@/components/layout/theme-toggle";
import { MobileNavDrawer } from "@/components/layout/mobile-nav-drawer";
import { NotificationBell } from "@/components/layout/notification-bell";
import { usePanelRouter } from "@/components/providers/panel-prefix-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { useNodesHealthAlert } from "@/hooks/use-nodes-health-alert";
import { useMenuTriggerModality } from "@/hooks/use-menu-trigger-modality";
import { highestNavAlert } from "@/lib/nav-alerts";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { resetPanelQueryCache } from "@/lib/auth/query-cache";
import { getStoredAdmin, panelAuth } from "@/lib/auth/session";
import { authApi } from "@/lib/api/endpoints";
import { ApiError } from "@/lib/api/client";

export function Topbar({ navigationPath }: { navigationPath?: string } = {}) {
  const { t } = useI18n();
  const router = usePanelRouter();
  const queryClient = useQueryClient();
  const [menuOpen, setMenuOpen] = useState(false);
  const userMenuModality = useMenuTriggerModality();
  const admin = getStoredAdmin();
  const { level: nodesLevel } = useNodesHealthAlert();
  const alerts = { nodes: nodesLevel };
  const menuLevel = highestNavAlert(alerts);
  const menuAlert = menuLevel !== "none";

  async function logout() {
    try {
      await authApi.logout();
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) {
        toast.error(err instanceof ApiError ? err.message : t("errors.requestFailed"));
        return;
      }
    }
    resetPanelQueryCache(queryClient);
    panelAuth.logout();
    router.replace("/login");
  }

  return (
    <>
      <header className="app-header-glass sticky top-0 z-40 flex h-14 min-w-0 w-full shrink-0 items-center gap-3 border-b border-border px-3 sm:px-4 md:h-16 md:gap-4 md:px-6">
        <Button
          variant="ghost"
          size="icon"
          className="app-menu-toggle relative md:hidden"
          onClick={() => setMenuOpen(true)}
          aria-label={
            menuAlert ? `${t("common.openMenu")} — ${t("nav.needsAttention")}` : t("common.openMenu")
          }
        >
          <Menu className="h-5 w-5" />
          {menuAlert ? (
            <HealthAlertDot level={menuLevel} pulse className="absolute end-1.5 top-1.5" />
          ) : null}
        </Button>

        <div data-panel-page-heading className="app-page-heading" />
        <div className="app-global-actions ms-auto flex min-w-0 items-center gap-1 sm:gap-2">
          <ThemeToggle />
          <NotificationBell />
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                size="icon"
                aria-label={t("common.userMenu")}
                data-menu-trigger=""
                data-menu-pointer-focus={userMenuModality.pointerFocus || undefined}
                onPointerDownCapture={userMenuModality.markPointerFocus}
              >
                <User className="h-4 w-4" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent
              align="end"
              className="w-48"
              data-menu-plain-focus=""
              onPointerDownCapture={userMenuModality.markPointerFocus}
              onPointerDownOutside={userMenuModality.markPointerFocus}
            >
              <DropdownMenuItem disabled className="text-xs text-muted-foreground">
                {admin?.username ?? t("common.administrator")}
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem onClick={() => router.push("/settings")}>
                {t("common.settings")}
              </DropdownMenuItem>
              <DropdownMenuItem onClick={() => void logout()} className="text-destructive">
                <LogOut className="h-4 w-4" />
                {t("common.logout")}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </header>
      <MobileNavDrawer
        internalPathOverride={navigationPath}
        open={menuOpen}
        onClose={() => setMenuOpen(false)}
        alerts={alerts}
      />
    </>
  );
}
