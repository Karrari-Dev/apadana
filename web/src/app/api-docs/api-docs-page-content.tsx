"use client";

import { useMemo, useState } from "react";
import Link from "next/link";
import { KeyRound } from "lucide-react";
import { CodeSnippet } from "@/components/enterprise/code-snippet";
import { CopyButton } from "@/components/enterprise/copy-button";
import { PageHeader } from "@/components/enterprise/page-header";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  API_KEY_HEADER,
  API_KEY_PLACEHOLDER,
  DEFAULT_RATE_LIMIT_PER_MINUTE,
  getDocumentedEndpoints,
  type HttpMethod,
} from "@/lib/api-docs/endpoints";
import {
  exampleCreateUser,
  exampleDeleteUser,
  exampleListUsers,
  panelOrigin,
  quickstartCurl,
  type ExampleLang,
} from "@/lib/api-docs/examples";
import { canReadApiKeys } from "@/lib/permissions";
import { usePanelPath } from "@/components/providers/panel-prefix-provider";
import { useResellerScope } from "@/hooks/use-reseller-scope";

const METHOD_VARIANT: Record<HttpMethod, "success" | "accent" | "warning" | "destructive" | "muted"> = {
  GET: "success",
  POST: "accent",
  PUT: "warning",
  PATCH: "warning",
  DELETE: "destructive",
};

function prettyJson(value: unknown): string {
  return JSON.stringify(value, null, 2);
}

export function ApiDocsPageContent() {
  const { t } = useI18n();
  const session = useAdminSession();
  const { isReseller, allowedProtocols, me } = useResellerScope();
  const path = usePanelPath();
  const endpoints = useMemo(
    () =>
      getDocumentedEndpoints({
        isReseller,
        allowTieredSpeed: Boolean(me?.allow_tiered_speed),
        allowedProtocols,
        resellerEnforcedTieredSpeed: Boolean(me?.tiered_speed?.enabled),
      }),
    [isReseller, me?.allow_tiered_speed, me?.tiered_speed?.enabled, allowedProtocols],
  );
  const origin = panelOrigin();
  const [lang, setLang] = useState<ExampleLang>("python");
  const curl = useMemo(() => quickstartCurl(origin), [origin]);
  const authHeader = `${API_KEY_HEADER}: ${API_KEY_PLACEHOLDER}`;

  if (!canReadApiKeys(session?.permissions)) {
    return (
      <div className="page-stack space-y-6">
        <PageHeader title={t("nav.apiDocs")} />
        <Card className="enterprise-card">
          <CardContent className="py-8 text-sm text-muted-foreground">{t("common.accessDenied")}</CardContent>
        </Card>
      </div>
    );
  }

  const examples: { id: string; title: string; code: string }[] = [
    { id: "create", title: t("apiDocs.exampleCreate"), code: exampleCreateUser(lang, origin) },
    { id: "list", title: t("apiDocs.exampleList"), code: exampleListUsers(lang, origin) },
    { id: "delete", title: t("apiDocs.exampleDelete"), code: exampleDeleteUser(lang, origin) },
  ];

  return (
    <div className="page-stack space-y-6 sm:space-y-8">
      <PageHeader
        title={t("apiDocs.title")}
        description={t("apiDocs.description")}
        actions={
          <Button asChild variant="outline" size="sm" className="w-full sm:w-auto">
            <Link href={path("/api-keys")}>
              <KeyRound className="me-1.5 h-4 w-4" />
              {t("apiDocs.manageKeys")}
            </Link>
          </Button>
        }
      />

      <Card className="enterprise-card">
        <CardHeader>
          <CardTitle>{t("apiDocs.quickstart")}</CardTitle>
          <CardDescription>{t("apiDocs.authTitle")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-sm text-muted-foreground">{t("apiDocs.authBody")}</p>
          <div className="flex min-w-0 items-start gap-2 rounded-[12px] bg-[var(--apd-neo-surface)] p-3 shadow-[var(--apd-neo-field-inset)]">
            <code dir="ltr" className="min-w-0 flex-1 break-all font-mono text-xs leading-relaxed sm:text-sm">
              {authHeader}
            </code>
            <CopyButton value={authHeader} label={t("common.copied")} />
          </div>
          <p className="text-sm text-muted-foreground">{t("apiDocs.authHint")}</p>
          <CodeSnippet value={curl} copied={t("common.copied")} />
        </CardContent>
      </Card>

      <section className="min-w-0 space-y-4">
        <h2 className="text-lg font-semibold">{t("apiDocs.endpoints.title")}</h2>
        <div className="space-y-3">
          {endpoints.map((endpoint) => (
            <Card key={`${endpoint.method}:${endpoint.path}`} className="enterprise-card">
              <CardHeader className="space-y-2">
                <div className="flex min-w-0 flex-wrap items-center gap-2">
                  <Badge variant={METHOD_VARIANT[endpoint.method]} className="shrink-0 border-0 shadow-[var(--apd-neo-control)]">
                    {endpoint.method}
                  </Badge>
                  <code dir="ltr" className="min-w-0 break-all rounded-[10px] bg-[var(--apd-neo-surface)] px-2 py-1 font-mono text-xs shadow-[var(--apd-neo-field-inset)] sm:text-sm">
                    {endpoint.path}
                  </code>
                </div>
                <CardTitle className="text-base">{t(endpoint.summaryKey)}</CardTitle>
                <CardDescription>
                  {t("apiDocs.requiredScope")}:{" "}
                  <code dir="ltr" className="rounded-[10px] bg-[var(--apd-neo-surface)] px-2 py-0.5 font-mono text-xs text-[var(--panel-icon-accent)] shadow-[var(--apd-neo-control-inset)]">
                    {endpoint.scope}
                  </code>
                  {endpoint.auth === "session" ? <span className="ms-2">{t("apiDocs.sessionAuth")}</span> : null}
                </CardDescription>
              </CardHeader>
              <CardContent className="grid min-w-0 gap-3 md:grid-cols-2">
                {endpoint.requestHeaders ? (
                  <CodeSnippet
                    title={t("apiDocs.requestHeaders")}
                    value={prettyJson(endpoint.requestHeaders)}
                    copied={t("common.copied")}
                  />
                ) : null}
                {endpoint.query ? (
                  <CodeSnippet
                    title={t("apiDocs.sampleQuery")}
                    value={prettyJson(endpoint.query)}
                    copied={t("common.copied")}
                  />
                ) : null}
                {endpoint.body ? (
                  <CodeSnippet
                    title={t("apiDocs.sampleBody")}
                    value={prettyJson(endpoint.body)}
                    copied={t("common.copied")}
                  />
                ) : null}
                {endpoint.response ? (
                  <CodeSnippet
                    title={endpoint.status ? `${t("apiDocs.sampleResponse")} (HTTP ${endpoint.status})` : t("apiDocs.sampleResponse")}
                    value={prettyJson(endpoint.response)}
                    copied={t("common.copied")}
                  />
                ) : null}
              </CardContent>
            </Card>
          ))}
        </div>
      </section>

      <Card className="enterprise-card">
        <CardHeader>
          <CardTitle>{t("apiDocs.examplesTitle")}</CardTitle>
          <CardDescription>{t("apiDocs.examplesHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <Tabs value={lang} onValueChange={(value) => setLang(value as ExampleLang)}>
            <TabsList className="w-full sm:w-auto">
              <TabsTrigger value="python">{t("apiDocs.langPython")}</TabsTrigger>
              <TabsTrigger value="javascript">{t("apiDocs.langJavaScript")}</TabsTrigger>
              <TabsTrigger value="php">{t("apiDocs.langPhp")}</TabsTrigger>
              <TabsTrigger value="curl">{t("apiDocs.langCurl")}</TabsTrigger>
            </TabsList>
          </Tabs>
          <div className="space-y-4">
            {examples.map((example) => (
              <div key={example.id} className="min-w-0 space-y-2">
                <h3 className="text-sm font-medium">{example.title}</h3>
                <CodeSnippet value={example.code} copied={t("common.copied")} />
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      <Card className="enterprise-card">
        <CardHeader>
          <CardTitle>{t("apiDocs.limitsTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p className="break-words">{t("apiDocs.rateLimitBody", { limit: DEFAULT_RATE_LIMIT_PER_MINUTE })}</p>
          <div>
            <p className="mb-2 font-medium">{t("apiDocs.errorsTitle")}</p>
            <ul className="space-y-2 text-muted-foreground">
              <li className="break-words rounded-[12px] bg-[var(--apd-neo-surface)] px-3 py-2 shadow-[var(--apd-neo-field-inset)]">
                <code className="font-mono text-[var(--panel-icon-accent)]">401</code> — {t("apiDocs.error401")}
              </li>
              <li className="break-words rounded-[12px] bg-[var(--apd-neo-surface)] px-3 py-2 shadow-[var(--apd-neo-field-inset)]">
                <code className="font-mono text-[var(--panel-icon-accent)]">403</code> — {t("apiDocs.error403")}
              </li>
              <li className="break-words rounded-[12px] bg-[var(--apd-neo-surface)] px-3 py-2 shadow-[var(--apd-neo-field-inset)]">
                <code className="font-mono text-[var(--panel-icon-accent)]">429</code> — {t("apiDocs.error429")}
              </li>
            </ul>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
