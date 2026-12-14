"use client";

import { useEffect, useState } from "react";
import { Moon, Sun } from "lucide-react";
import { useTheme } from "next-themes";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";

export function SubscriptionThemeToggle() {
  const { t } = useI18n();
  const { theme, setTheme, resolvedTheme } = useTheme();
  const [mounted, setMounted] = useState(false);

  useEffect(() => setMounted(true), []);

  if (!mounted) {
    return <div className="h-11 w-11 shrink-0" aria-hidden />;
  }

  const active = theme === "system" ? resolvedTheme : theme;
  const isDark = active === "dark";

  return (
    <Button type="button" variant="outline" size="icon" data-panel-icon-button data-subscription-theme-toggle
      onClick={() => setTheme(isDark ? "light" : "dark")}
      aria-pressed={isDark} aria-label={t("subscription.themeGroup")}
      title={t(isDark ? "subscription.themeLight" : "subscription.themeDark")}>
      {isDark ? <Moon className="h-4 w-4" aria-hidden /> : <Sun className="h-4 w-4" aria-hidden />}
    </Button>
  );
}
