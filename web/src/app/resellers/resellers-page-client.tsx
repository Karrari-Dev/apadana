"use client";

import { ResellersPageContent } from "@/components/resellers/resellers-page-content";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { Card, CardContent } from "@/components/ui/card";
import { PageHeader } from "@/components/enterprise/page-header";
import { canManageResellers } from "@/lib/permissions";

export default function ResellersPageClient() {
  const { t } = useI18n();
  const permissions = useAdminSession()?.permissions;

  if (!canManageResellers(permissions)) {
    return (
      <div className="space-y-6">
        <PageHeader title={t("resellers.title")} description="" />
        <Card className="enterprise-card">
          <CardContent className="py-8 text-sm text-muted-foreground">
            {t("resellers.accessDenied")}
          </CardContent>
        </Card>
      </div>
    );
  }

  return <ResellersPageContent />;
}
