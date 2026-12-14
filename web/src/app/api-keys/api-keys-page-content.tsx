"use client";

import { PageHeader } from "@/components/enterprise/page-header";
import { ApiKeysManager } from "@/components/api-keys/api-keys-manager";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { Card, CardContent } from "@/components/ui/card";
import { canReadApiKeys } from "@/lib/permissions";

export function ApiKeysPageContent() {
  const { t } = useI18n();
  const session = useAdminSession();

  if (!canReadApiKeys(session?.permissions)) {
    return (
      <div className="page-stack space-y-6">
        <PageHeader title={t("nav.apiKeys")} />
        <Card className="enterprise-card overflow-hidden">
          <CardContent className="px-3 py-8 sm:px-6">
            <p className="text-sm text-muted-foreground">{t("common.accessDenied")}</p>
          </CardContent>
        </Card>
      </div>
    );
  }

  return <ApiKeysManager />;
}
