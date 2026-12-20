"use client";

import dynamic from "next/dynamic";
import { useEffect, useState } from "react";
import { ApiError } from "@/lib/api/client";
import { PageHeader } from "@/components/enterprise/page-header";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { ErrorState } from "@/components/enterprise/error-state";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { usePanelSettings } from "@/hooks/use-panel-settings";
import { canAccessSettings, canWriteSettings } from "@/lib/permissions";
import { PROJECT_LINKS } from "@/lib/version";
import { ResellerLanguageCard } from "@/components/settings/reseller-language-card";

function SettingsPanelFallback() {
  return <Skeleton className="h-80 w-full rounded-lg" />;
}

const SettingsGeneralPanel = dynamic(
  () => import("@/components/settings/settings-general-panel").then((m) => m.SettingsGeneralPanel),
  { loading: SettingsPanelFallback },
);

const SettingsThemePanel = dynamic(
  () => import("@/components/settings/settings-theme-panel").then((m) => m.SettingsThemePanel),
  { loading: SettingsPanelFallback },
);

const SettingsProtocolsPanel = dynamic(
  () => import("@/components/settings/settings-protocols-panel").then((module) => module.SettingsProtocolsPanel),
  { loading: SettingsPanelFallback },
);
const SettingsTieredSpeedPanel = dynamic(
  () => import("@/components/settings/settings-tiered-speed-panel").then((module) => module.SettingsTieredSpeedPanel),
  { loading: SettingsPanelFallback },
);
const SettingsSubscriptionPanel = dynamic(
  () => import("@/components/settings/settings-subscription-panel").then((module) => module.SettingsSubscriptionPanel),
  { loading: SettingsPanelFallback },
);
const SettingsSubAppearancePanel = dynamic(
  () =>
    import("@/components/settings/settings-sub-appearance-panel").then((module) => module.SettingsSubAppearancePanel),
  { loading: SettingsPanelFallback },
);
const SettingsSslPanel = dynamic(
  () => import("@/components/settings/settings-ssl-panel").then((module) => module.SettingsSslPanel),
  { loading: SettingsPanelFallback },
);
const SettingsAccountPanel = dynamic(
  () => import("@/components/settings/settings-account-panel").then((module) => module.SettingsAccountPanel),
  { loading: SettingsPanelFallback },
);
const SettingsMfaPanel = dynamic(
  () => import("@/components/settings/settings-mfa-panel").then((module) => module.SettingsMfaPanel),
  { loading: SettingsPanelFallback },
);
const SettingsTelegramPanel = dynamic(
  () => import("@/components/settings/settings-telegram-panel").then((module) => module.SettingsTelegramPanel),
  { loading: SettingsPanelFallback },
);
const PROJECT_LINK_ROWS: { key: keyof typeof PROJECT_LINKS; label: string }[] = [
  { key: "telegram", label: "Telegram" },
  { key: "github", label: "GitHub" },
];

function AboutCard() {
  const { t } = useI18n();
  const rows = PROJECT_LINK_ROWS.filter(({ key }) => PROJECT_LINKS[key].trim().length > 0);
  if (rows.length === 0) {
    return null;
  }
  return (
    <Card className="enterprise-card">
      <CardHeader>
        <CardTitle>{t("settings.about")}</CardTitle>
        <CardDescription>{t("settings.aboutDescription")}</CardDescription>
      </CardHeader>
      <CardContent className="space-y-2 text-sm text-muted-foreground">
        {rows.map(({ key, label }) => (
          <p key={key}>
            <span className="text-foreground">{label}: </span>
            <a
              href={PROJECT_LINKS[key]}
              target="_blank"
              rel="noopener noreferrer"
              className="break-all underline underline-offset-2 hover:text-foreground"
            >
              {PROJECT_LINKS[key]}
            </a>
          </p>
        ))}
      </CardContent>
    </Card>
  );
}

function AdminSubscriptionSections({ panelPort }: { panelPort: number }) {
  const { t } = useI18n();
  const [surface, setSurface] = useState("portal");
  return (
    <Tabs value={surface} onValueChange={setSurface}>
      <TabsList className="flex h-auto w-full flex-wrap gap-1">
        <TabsTrigger value="portal">{t("settings.subscriptionPortalTab")}</TabsTrigger>
        <TabsTrigger value="page">{t("settings.subscriptionPageTab")}</TabsTrigger>
      </TabsList>
      <TabsContent value="portal" forceMount className="mt-4 data-[state=inactive]:hidden">
        <SettingsSubscriptionPanel panelPort={panelPort} />
      </TabsContent>
      <TabsContent value="page" forceMount className="mt-4 data-[state=inactive]:hidden">
        <SettingsSubAppearancePanel scope="admin" section="brand" active={surface === "page"} />
      </TabsContent>
    </Tabs>
  );
}

export default function SettingsPageContent() {
  const { t } = useI18n();
  const session = useAdminSession();
  const permissions = session?.permissions;
  const [panelPort, setPanelPort] = useState<number | null>(null);
  const panelSettings = usePanelSettings(session?.role !== "reseller");

  useEffect(() => {
    if (panelSettings.data) setPanelPort(panelSettings.data.ui_port);
  }, [panelSettings.data]);

  const showTelegram = canWriteSettings(permissions);
  const isReseller = session?.role === "reseller";

  if (!canAccessSettings(permissions, session?.role)) {
    return (
      <div className="page-stack space-y-6">
        <PageHeader title={t("nav.settings")} description="" />
        <Card className="enterprise-card">
          <CardContent className="py-8 text-sm text-muted-foreground">{t("common.accessDenied")}</CardContent>
        </Card>
      </div>
    );
  }

  if (isReseller) {
    return (
      <div className="page-stack space-y-6">
        <PageHeader title={t("nav.settings")} description={t("settings.themePageHintReseller")} />
        <ResellerLanguageCard />
        <Tabs defaultValue="subscription">
          <TabsList className="flex h-auto w-full flex-wrap gap-1">
            <TabsTrigger value="subscription">{t("settings.subscription")}</TabsTrigger>
            <TabsTrigger value="theme">{t("settings.theme")}</TabsTrigger>
          </TabsList>
          <TabsContent value="subscription" forceMount className="mt-4 data-[state=inactive]:hidden">
            <SettingsSubAppearancePanel scope="reseller" section="brand" />
          </TabsContent>
          <TabsContent value="theme" forceMount className="mt-4 data-[state=inactive]:hidden">
            <SettingsThemePanel scope="reseller" />
          </TabsContent>
        </Tabs>
      </div>
    );
  }

  return (
    <div className="page-stack space-y-6">
      <PageHeader title={t("nav.settings")} description={t("settings.description")} />

      <Tabs defaultValue="general">
        <TabsList className="flex h-auto w-full flex-wrap gap-1">
          <TabsTrigger value="general">{t("settings.general")}</TabsTrigger>
          <TabsTrigger value="protocols">{t("settings.protocols")}</TabsTrigger>
          <TabsTrigger value="tiered-speed">{t("settings.tieredSpeed")}</TabsTrigger>
          <TabsTrigger value="subscription">{t("settings.subscription")}</TabsTrigger>
          <TabsTrigger value="ssl">{t("settings.ssl")}</TabsTrigger>
          <TabsTrigger value="authentication">{t("settings.authentication")}</TabsTrigger>
          {showTelegram ? <TabsTrigger value="telegram">{t("settings.telegram")}</TabsTrigger> : null}
          <TabsTrigger value="theme">{t("settings.theme")}</TabsTrigger>
        </TabsList>

        <TabsContent value="general" className="mt-4 space-y-4">
          {panelSettings.isError ? (
            <ErrorState
              message={
                panelSettings.error instanceof ApiError
                  ? panelSettings.error.message
                  : t("settings.loadError")
              }
              onRetry={() => void panelSettings.refetch()}
            />
          ) : (
            <>
              <SettingsGeneralPanel onPanelPortChange={setPanelPort} />
              <AboutCard />
            </>
          )}
        </TabsContent>

        <TabsContent value="protocols" className="mt-4">
          <SettingsProtocolsPanel showTargetSelect />
        </TabsContent>

        <TabsContent value="tiered-speed" className="mt-4">
          <SettingsTieredSpeedPanel />
        </TabsContent>

        <TabsContent value="subscription" className="mt-4">
          <AdminSubscriptionSections panelPort={panelPort ?? panelSettings.data?.ui_port ?? 3000} />
        </TabsContent>

        <TabsContent value="ssl" className="mt-4">
          <SettingsSslPanel />
        </TabsContent>

        <TabsContent value="authentication" className="mt-4 space-y-4">
          <SettingsAccountPanel />
          <SettingsMfaPanel />
        </TabsContent>

        {showTelegram ? (
          <TabsContent value="telegram" className="mt-4">
            <SettingsTelegramPanel />
          </TabsContent>
        ) : null}

        <TabsContent value="theme" className="mt-4">
          <SettingsThemePanel />
        </TabsContent>
      </Tabs>
    </div>
  );
}
