"use client";
import { useLayoutEffect } from "react";
import { usePathname } from "next/navigation";
import { useTheme } from "next-themes";
import { currentThemeMode, hydrateThemeColors, paintThemeColors, setThemePersistHooks } from "@/components/providers/theme-fx";
import { scheduleThemePackPersist, syncThemeFromServer } from "@/components/providers/theme-sync";
import { isCustomerSubscriptionPath } from "@/lib/subscription-path";
import { isSubscriptionUiMode } from "@/lib/ui-mode";

export function ThemeFxProvider({ children }: { children: React.ReactNode }) {
  const { resolvedTheme } = useTheme();
  const pathname = usePathname();
  const skipAdminTheme = isSubscriptionUiMode() || isCustomerSubscriptionPath(pathname);
  useLayoutEffect(() => {
    if (skipAdminTheme) { setThemePersistHooks(null); return; }
    setThemePersistHooks({ onPackChanged: scheduleThemePackPersist });
    void hydrateThemeColors().catch(() => undefined).finally(() => {
      void syncThemeFromServer().catch(() => undefined);
    });
    return () => setThemePersistHooks(null);
  }, [skipAdminTheme]);
  useLayoutEffect(() => {
    if (!skipAdminTheme) paintThemeColors(resolvedTheme === "dark" ? "dark" : "light");
  }, [resolvedTheme, skipAdminTheme]);
  useLayoutEffect(() => {
    if (skipAdminTheme) return;
    const observer = new MutationObserver(() => paintThemeColors(currentThemeMode()));
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => observer.disconnect();
  }, [skipAdminTheme]);
  return <>{children}</>;
}
