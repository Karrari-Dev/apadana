"use client";

import { useState } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { ShieldAlert } from "lucide-react";
import { PageHeader } from "@/components/enterprise/page-header";
import { AuditFeedPanel } from "@/components/logs/audit-feed";
import { EventsFeedPanel } from "@/components/logs/events-feed";
import { EmptyState } from "@/components/enterprise/empty-state";
import { usePanelPath } from "@/components/providers/panel-prefix-provider";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { canAccessLogs } from "@/components/layout/nav-items";
import { logTabAddress, logTabFromSearch, type LogTab } from "@/lib/logs/tab-address";

export default function LogsPageContent() {
  const { t } = useI18n();
  const searchParams = useSearchParams();
  const router = useRouter();
  const path = usePanelPath();
  const [tab, setTab] = useState<LogTab>(() => logTabFromSearch(searchParams.toString()));
  const permissions = useAdminSession()?.permissions;

  function showTab(next: string) {
    const selected: LogTab = next === "audit" ? "audit" : "events";
    setTab(selected);
    if (typeof window === "undefined") return;
    const target = logTabAddress(`${window.location.pathname}${window.location.search}${window.location.hash}`, selected);
    const current = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    if (target !== current) window.history.replaceState(window.history.state ?? {}, "", target);
  }

  if (!canAccessLogs(permissions)) {
    return (
      <div className="page-stack space-y-6">
        <PageHeader title={t("logs.title")} description={t("logs.restrictedDescription")} />
        <EmptyState
          icon={ShieldAlert}
          title={t("logs.accessDeniedTitle")}
          description={t("logs.accessDeniedDesc")}
          action={
            <Button variant="outline" onClick={() => router.push(path("/dashboard"))}>
              {t("logs.backToOverview")}
            </Button>
          }
        />
      </div>
    );
  }

  return (
    <div className="page-stack space-y-6">
      <PageHeader title={t("logs.title")} description={t("logs.description")} />

      <Tabs value={tab} onValueChange={showTab}>
        <TabsList className="w-full sm:w-auto">
          <TabsTrigger value="events">{t("logs.events")}</TabsTrigger>
          <TabsTrigger value="audit">{t("logs.audit")}</TabsTrigger>
        </TabsList>
        <TabsContent value="events" className="mt-4">
          <EventsFeedPanel />
        </TabsContent>
        <TabsContent value="audit" className="mt-4">
          <AuditFeedPanel />
        </TabsContent>
      </Tabs>
    </div>
  );
}

