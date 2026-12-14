"use client";

import { useEffect } from "react";
import { useI18n } from "@/components/providers/i18n-provider";
import { usePanelPath, usePanelRouter } from "@/components/providers/panel-prefix-provider";

export default function AuditRedirectPage() {
  const { t } = useI18n();
  const path = usePanelPath();
  const router = usePanelRouter();

  useEffect(() => {
    router.replace(`${path("/logs")}?tab=audit`);
  }, [path, router]);

  return (
    <div className="flex app-fill-h items-center justify-center text-sm text-muted-foreground">
      {t("common.redirecting")}
    </div>
  );
}
