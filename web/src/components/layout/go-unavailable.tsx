"use client";
import { Card, CardContent } from "@/components/ui/card";
import { PageHeader } from "@/components/enterprise/page-header";
import { useI18n } from "@/components/providers/i18n-provider";
import { usePanelPrefix } from "@/components/providers/panel-prefix-provider";
import Link from "next/link";

export function GoUnavailable() {
  const { t } = useI18n();
  const { path } = usePanelPrefix();
  return <div className="page-stack space-y-6"><PageHeader title="APADANA" description={t("go.unavailable")} /><Card className="enterprise-card"><CardContent className="space-y-4 pt-4"><p className="text-sm text-muted-foreground">{t("go.capabilities")}</p><Link className="text-accent-text" href={path("/users")}>{t("users.title")} →</Link></CardContent></Card></div>;
}
