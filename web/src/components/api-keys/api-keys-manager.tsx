"use client";

import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Plus, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import { EmptyState } from "@/components/enterprise/empty-state";
import { ErrorState } from "@/components/enterprise/error-state";
import { PageHeader } from "@/components/enterprise/page-header";
import { TableSkeleton } from "@/components/enterprise/table-skeleton";
import { CopyButton } from "@/components/enterprise/copy-button";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import shellStyles from "@/components/layout/panel-shell.module.css";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError } from "@/lib/api/client";
import { apiKeysApi } from "@/lib/api/endpoints";
import { canWriteApiKeys } from "@/lib/permissions";
import { formatDate } from "@/lib/utils";
import type { ApiKeyCreated, ApiKeyRead } from "@/types/api";

function scopeLabel(t: (key: string) => string, scope: string): string {
  const key = `apiKeys.scopeLabels.${scope}`;
  const label = t(key);
  return label === key ? scope : label;
}

function lastUsedLabel(t: (key: string, vars?: Record<string, string | number>) => string, iso: string | null): string {
  if (!iso) return t("apiKeys.neverUsed");
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return t("apiKeys.neverUsed");
  const deltaSec = Math.max(0, Math.floor((Date.now() - then) / 1000));
  if (deltaSec < 60) return t("apiKeys.justNow");
  if (deltaSec < 3600) return t("apiKeys.minutesAgo", { count: Math.floor(deltaSec / 60) });
  if (deltaSec < 86400) return t("apiKeys.hoursAgo", { count: Math.floor(deltaSec / 3600) });
  return t("apiKeys.daysAgo", { count: Math.floor(deltaSec / 86400) });
}

export function ApiKeysManager() {
  const { t } = useI18n();
  const session = useAdminSession();
  const canWrite = canWriteApiKeys(session?.permissions);
  const queryClient = useQueryClient();
  const query = useQuery({
    queryKey: ["api-keys"],
    queryFn: () => apiKeysApi.list(),
    refetchOnMount: true,
  });

  const [createOpen, setCreateOpen] = useState(false);
  const [name, setName] = useState("");
  const [createAttempted, setCreateAttempted] = useState(false);
  const [scopes, setScopes] = useState<string[]>([]);
  const [expiryDays, setExpiryDays] = useState<number | null>(null);
  const [secret, setSecret] = useState<ApiKeyCreated | null>(null);
  const [secretKind, setSecretKind] = useState<"created" | "rotated">("created");
  const [pendingRevoke, setPendingRevoke] = useState<ApiKeyRead | null>(null);
  const [pendingRotate, setPendingRotate] = useState<ApiKeyRead | null>(null);

  const grantable = query.data?.grantable_scopes ?? [];

  const createMutation = useMutation({
    mutationFn: () =>
      apiKeysApi.create({
        name: name.trim(),
        scopes,
        expires_in_days: expiryDays,
      }),
    onSuccess: (created) => {
      setCreateOpen(false);
      setCreateAttempted(false);
      setName("");
      setScopes([]);
      setExpiryDays(null);
      setSecretKind("created");
      setSecret(created);
      toast.success(t("apiKeys.created"));
      void queryClient.invalidateQueries({ queryKey: ["api-keys"] });
    },
    onError: (error) => {
      const message = error instanceof ApiError ? error.message : t("apiKeys.createError");
      toast.error(message);
    },
  });

  const revokeMutation = useMutation({
    mutationFn: (id: number) => apiKeysApi.revoke(id),
    onSuccess: () => {
      setPendingRevoke(null);
      toast.success(t("apiKeys.revoked"));
      void queryClient.invalidateQueries({ queryKey: ["api-keys"] });
    },
    onError: (error) => {
      toast.error(error instanceof ApiError ? error.message : t("common.error"));
    },
  });

  const rotateMutation = useMutation({
    mutationFn: (id: number) => apiKeysApi.rotate(id),
    onSuccess: (created) => {
      setPendingRotate(null);
      setSecretKind("rotated");
      setSecret(created);
      toast.success(t("apiKeys.rotated"));
      void queryClient.invalidateQueries({ queryKey: ["api-keys"] });
    },
    onError: (error) => {
      toast.error(error instanceof ApiError ? error.message : t("common.error"));
    },
  });

  const atCap = (query.data?.active_count ?? 0) >= (query.data?.max_active ?? 10);
  const missingName = !name.trim();
  const missingScopes = scopes.length === 0;

  const expiryOptions = useMemo(
    () => [
      { value: null as number | null, label: t("apiKeys.expiryNever") },
      { value: 90, label: t("apiKeys.expiry90") },
      { value: 365, label: t("apiKeys.expiry365") },
    ],
    [t],
  );

  const createButton = canWrite ? (
    <Button type="button" size="sm" onClick={() => { setCreateAttempted(false); setCreateOpen(true); }} disabled={atCap}>
      <Plus className="h-4 w-4" />
      {t("apiKeys.create")}
    </Button>
  ) : null;

  return (
    <div className="page-stack space-y-6">
      <PageHeader
        title={t("apiKeys.title")}
        description={t("apiKeys.description")}
        actions={createButton}
      />

      <Card className="enterprise-card overflow-hidden">
        <CardContent className="space-y-4 px-3 pt-4 sm:px-6 sm:pt-6">
          {query.isError ? (
            <ErrorState
              message={query.error instanceof Error ? query.error.message : t("apiKeys.loadError")}
              onRetry={() => void query.refetch()}
            />
          ) : query.isLoading ? (
            <TableSkeleton rows={4} cols={4} />
          ) : !query.data?.items.length ? (
            <EmptyState
              icon={KeyRound}
              title={t("apiKeys.emptyTitle")}
              description={t("apiKeys.emptyDescription")}
              action={
                canWrite ? (
                  <Button type="button" size="sm" data-panel-primary-emphasis onClick={() => setCreateOpen(true)}>
                    <Plus className="h-4 w-4" />
                    {t("apiKeys.create")}
                  </Button>
                ) : undefined
              }
            />
          ) : (
            <>
              <p className="inline-flex rounded-[12px] bg-[var(--apd-neo-surface)] px-3 py-1.5 text-sm tabular-nums text-muted-foreground shadow-[var(--apd-neo-control-inset)]">
                {query.data.active_count} / {query.data.max_active}
              </p>
              <div className="space-y-3">
                {query.data.items.map((item) => (
                  <article key={item.id} className="rounded-[15px] bg-[var(--apd-neo-surface)] p-3 shadow-[var(--apd-neo-user-row)] sm:p-4">
                    <div className="flex flex-wrap items-start justify-between gap-3">
                      <div className="min-w-0">
                        <div className="font-medium">{item.name || item.prefix}</div>
                        <div className="mt-0.5 font-mono text-xs text-muted-foreground">
                          {item.prefix}***
                        </div>
                      </div>
                      {canWrite ? (
                        <div className="flex flex-wrap gap-2">
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            onClick={() => setPendingRotate(item)}
                          >
                            <RefreshCw className="h-3.5 w-3.5" />
                            {t("apiKeys.rotate")}
                          </Button>
                          <Button
                            type="button"
                            variant="destructive"
                            size="sm"
                            onClick={() => setPendingRevoke(item)}
                          >
                            {t("apiKeys.revoke")}
                          </Button>
                        </div>
                      ) : null}
                    </div>
                    <div className="mt-3 flex flex-wrap gap-1.5">
                      {item.scopes.map((scope) => (
                        <span key={scope} className="rounded-[10px] bg-[var(--apd-neo-surface)] px-2 py-1 font-mono text-xs text-[var(--panel-icon-accent)] shadow-[var(--apd-neo-control-inset)]">
                          {scope}
                        </span>
                      ))}
                    </div>
                    <div className="mt-3 text-xs text-muted-foreground">
                      <div>{lastUsedLabel(t, item.last_used_at)}</div>
                      {item.last_used_at ? (
                        <div className="mt-0.5 tabular-nums" title={formatDate(item.last_used_at)}>
                          {formatDate(item.last_used_at)}
                        </div>
                      ) : null}
                      {item.expires_at ? (
                        <div className="mt-0.5 tabular-nums" title={formatDate(item.expires_at)}>
                          {t("apiKeys.expiry")}: {formatDate(item.expires_at)}
                        </div>
                      ) : null}
                    </div>
                  </article>
                ))}
              </div>
            </>
          )}
        </CardContent>
      </Card>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <DialogHeader>
            <DialogTitle>{t("apiKeys.create")}</DialogTitle>
            <DialogDescription>{t("apiKeys.scopesHint")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="api-key-name">{t("apiKeys.name")}</Label>
              <Input
                id="api-key-name"
                aria-invalid={createAttempted && missingName}
                aria-describedby={createAttempted && missingName ? "api-key-name-error" : undefined}
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder={t("apiKeys.namePlaceholder")}
                maxLength={64}
              />
              {createAttempted && missingName ? <p id="api-key-name-error" role="alert" className="text-xs text-destructive">{t("apiKeys.nameRequired")}</p> : null}
            </div>
            <div className="space-y-2">
              <Label id="api-key-scopes-label">{t("apiKeys.scopes")}</Label>
              <div role="group" aria-labelledby="api-key-scopes-label" aria-describedby={createAttempted && missingScopes ? "api-key-scopes-error" : undefined} className="grid gap-2 sm:grid-cols-2">
                {grantable.map((scope) => {
                  const checked = scopes.includes(scope);
                  return (
                    <label key={scope} className={`flex items-start gap-2 rounded-[12px] bg-[var(--apd-neo-surface)] p-2 text-sm ${checked ? "text-[var(--panel-icon-accent)] shadow-[var(--apd-neo-menu-selection)]" : "shadow-[var(--apd-neo-field-inset)]"}`}>
                      <Checkbox
                        checked={checked}
                        onCheckedChange={(value) => {
                          setScopes((current) =>
                            value === true
                              ? [...current, scope]
                              : current.filter((item) => item !== scope),
                          );
                        }}
                      />
                      <span>
                        <span className="block font-medium">{scopeLabel(t, scope)}</span>
                        <span className="font-mono text-xs text-muted-foreground">{scope}</span>
                      </span>
                    </label>
                  );
                })}
              </div>
              {createAttempted && missingScopes ? (
                <p id="api-key-scopes-error" role="alert" className="text-xs text-destructive">{t("apiKeys.scopesRequired")}</p>
              ) : null}
            </div>
            <div className="space-y-2">
              <Label>{t("apiKeys.expiry")}</Label>
              <div className="flex flex-wrap gap-2">
                {expiryOptions.map((option) => {
                  const selected = expiryDays === option.value;
                  return (
                    <Button
                      key={String(option.value)}
                      type="button"
                      size="sm"
                      variant="outline"
                      aria-pressed={selected}
                      data-panel-selected={selected || undefined}
                      onClick={() => setExpiryDays(option.value)}
                    >
                      {option.label}
                    </Button>
                  );
                })}
              </div>
            </div>
            {atCap ? (
              <p className="rounded-[12px] bg-[var(--apd-neo-surface)] p-3 text-sm text-destructive shadow-[var(--apd-neo-field-inset)]">
                {t("apiKeys.capReached", { max: query.data?.max_active ?? 10 })}
              </p>
            ) : null}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setCreateOpen(false)}>
                {t("common.cancel")}
              </Button>
              <Button type="button" disabled={createMutation.isPending || atCap} onClick={() => {
                setCreateAttempted(true);
                if (!missingName && !missingScopes) createMutation.mutate();
              }}>
                {t("apiKeys.create")}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      <Dialog open={secret != null} onOpenChange={(open) => !open && setSecret(null)}>
        <DialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <DialogHeader>
            <DialogTitle>
              {secretKind === "rotated" ? t("apiKeys.rotatedTitle") : t("apiKeys.createdTitle")}
            </DialogTitle>
          </DialogHeader>
          <div className="space-y-4">
            <div className="rounded-[12px] bg-[var(--apd-neo-surface)] p-4 text-sm shadow-[var(--apd-neo-field-inset)]">
              <p className="font-medium text-[var(--panel-icon-accent)]">{t("apiKeys.oneTimeWarning")}</p>
            </div>
            <div className="flex items-center gap-2 rounded-[12px] bg-[var(--apd-neo-surface)] p-3 shadow-[var(--apd-neo-field-inset)]">
              <code className="min-w-0 flex-1 break-all font-mono text-sm">{secret?.key}</code>
              {secret ? <CopyButton value={secret.key} label={t("common.copied")} /> : null}
            </div>
            <div className="flex justify-end">
              <Button type="button" onClick={() => setSecret(null)}>
                {t("apiKeys.close")}
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      <AlertDialog open={pendingRevoke != null} onOpenChange={(open) => !open && setPendingRevoke(null)}>
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("apiKeys.revokeTitle")}</AlertDialogTitle>
            <AlertDialogDescription>{t("apiKeys.revokeDescription")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={() => pendingRevoke && revokeMutation.mutate(pendingRevoke.id)}
            >
              {t("apiKeys.revoke")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={pendingRotate != null} onOpenChange={(open) => !open && setPendingRotate(null)}>
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("apiKeys.rotateTitle")}</AlertDialogTitle>
            <AlertDialogDescription>{t("apiKeys.rotateDescription")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => pendingRotate && rotateMutation.mutate(pendingRotate.id)}>
              {t("apiKeys.rotate")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
