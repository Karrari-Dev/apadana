"use client";

import { Suspense, useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { UsersRouteLoading } from "@/components/navigation/route-loading";
import { ErrorState } from "@/components/enterprise/error-state";
import { PageHeader } from "@/components/enterprise/page-header";
import { useI18n } from "@/components/providers/i18n-provider";
import { useInternalPathname } from "@/components/providers/panel-prefix-provider";
import { Card, CardContent } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { UserDetailContent } from "@/components/users/user-detail-content";
import { resolveUserId } from "@/lib/user-id-from-path";
import { GoUsersPage } from "@/components/users/go-users-page";
import { GO_BACKEND } from "@/lib/go-capabilities";

export default function UserDetailPage() {
  const { t } = useI18n();
  const params = useParams<{ id?: string }>();
  const internalPath = useInternalPathname();
  const [userId, setUserId] = useState(() => resolveUserId(params?.id, internalPath));
  const [resolved, setResolved] = useState(() => userId > 0);

  useEffect(() => {
    setUserId(resolveUserId(params?.id, internalPath));
    setResolved(true);
  }, [params?.id, internalPath]);

  if (!resolved || !userId) {
    if (resolved && !userId) {
      return (
        <div className="space-y-6">
          <PageHeader title={t("users.detail.user")} description={t("users.detail.description")} />
          <ErrorState message={t("users.detail.loadError")} />
        </div>
      );
    }
    return (
      <div className="space-y-6">
        <PageHeader title={t("users.detail.loading")} description={t("users.detail.description")} />
        <Card className="enterprise-card">
          <CardContent className="grid gap-4 py-6 sm:grid-cols-2 lg:grid-cols-3">
            {Array.from({ length: 6 }).map((_, i) => (
              <Skeleton key={i} className="h-14 w-full" />
            ))}
          </CardContent>
        </Card>
      </div>
    );
  }

  return GO_BACKEND ? <Suspense fallback={<UsersRouteLoading />}><GoUsersPage userID={userId} /></Suspense> : <UserDetailContent userId={userId} />;
}
