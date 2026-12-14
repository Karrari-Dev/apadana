"use client";

import shellStyles from "@/components/layout/panel-shell.module.css";
import styles from "./users.module.css";
import { useEffect, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Link2, Loader2, RefreshCw } from "lucide-react";
import { toast } from "sonner";
import type { User } from "@/types/api";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { QrCodeImage } from "@/components/users/wireguard-qr";
import { useI18n } from "@/components/providers/i18n-provider";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { ApiError } from "@/lib/api/client";
import { usersApi } from "@/lib/api/endpoints";
import { copyTextToClipboard } from "@/lib/copy-text";
import { downloadQrPng } from "@/lib/download";
import { canWriteUsers } from "@/lib/permissions";
import { subscriptionLinkQueryKey } from "@/lib/subscription-link-query";

interface UserSubscriptionDialogProps {
  user: User | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}

export function UserSubscriptionDialog({ user, open, onOpenChange }: UserSubscriptionDialogProps) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const canWrite = canWriteUsers(useAdminSession()?.permissions);
  const [copied, setCopied] = useState(false);
  const [regenerating, setRegenerating] = useState(false);
  const [qrDownloading, setQrDownloading] = useState(false);
  const copiedTimer = useRef<number | null>(null);

  useEffect(
    () => () => {
      if (copiedTimer.current !== null) window.clearTimeout(copiedTimer.current);
    },
    [],
  );

  useEffect(() => {
    if (!open) {
      setCopied(false);
      setQrDownloading(false);
      setRegenerating(false);
    }
  }, [open]);

  const linkQuery = useQuery({
    queryKey: user ? subscriptionLinkQueryKey(user.id) : ["users", "subscription-link", "none"],
    queryFn: () => usersApi.subscriptionLink(user!.id),
    enabled: open && user != null,
    staleTime: 0,
    gcTime: 60_000,
    refetchOnMount: "always",
    refetchOnWindowFocus: true,
  });

  const subUrl = linkQuery.data?.url ?? "";
  const loading = linkQuery.isLoading && !subUrl;
  const showQr = Boolean(subUrl) && !linkQuery.isError;

  useEffect(() => {
    setCopied(false);
  }, [subUrl]);

  async function copyLink() {
    if (!subUrl) return;
    await copyTextToClipboard(subUrl);
    setCopied(true);
    if (copiedTimer.current !== null) window.clearTimeout(copiedTimer.current);
    copiedTimer.current = window.setTimeout(() => setCopied(false), 2000);
  }

  async function regenerate() {
    if (!user) return;
    setRegenerating(true);
    try {
      const link = await usersApi.regenerateSubscription(user.id);
      queryClient.setQueryData(subscriptionLinkQueryKey(user.id), link);
      toast.success(t("users.subscriptionDialog.regenerated"));
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("users.subscriptionDialog.regenerateFailed"));
    } finally {
      setRegenerating(false);
    }
  }

  async function downloadQr() {
    if (!subUrl || !user) return;
    setQrDownloading(true);
    try {
      await downloadQrPng(`${user.username}-subscription-qr`, subUrl);
      toast.success(t("subscription.toasts.qrDownloaded"));
    } catch (err) {
      toast.error(err instanceof Error ? err.message : t("subscription.toasts.qrDownloadError"));
    } finally {
      setQrDownloading(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent initialFocus="content" data-users-modal="subscription" className={`apd-neo-tokens ${shellStyles.dialog} ${styles.dialog}`}>
        <DialogHeader className={styles.dialogHeader}>
          <DialogTitle className="flex items-center gap-2">
            <Link2 className="h-5 w-5 text-info" />
            {t("users.rowActions.subscriptionLink")}
          </DialogTitle>
          <DialogDescription>{t("users.subscriptionDialog.description")}</DialogDescription>
        </DialogHeader>

        {user && (
          <>
          <div className={styles.dialogBody}>
            <div className={styles.subscriptionIdentity}>
              <p className="user-name font-medium text-foreground">{user.username}</p>
            </div>

            <div className={styles.subscriptionGrid}>
            {loading ? (
              <div className={styles.qrCard}>
                <div className="flex h-[180px] w-[180px] max-w-full items-center justify-center">
                  <Loader2 className="h-6 w-6 animate-spin text-muted-foreground" />
                </div>
                <span className="text-xs text-muted-foreground">{t("common.loading")}</span>
              </div>
            ) : null}

            {showQr ? (
              <button
                type="button"
                onClick={() => void downloadQr()}
                disabled={qrDownloading}
                aria-label={t("users.subscriptionDialog.qrHint")}
                className={styles.qrCard}
              >
                <QrCodeImage
                  payload={subUrl}
                  size={180}
                  alt={t("subscription.qrAlt")}
                  className="max-w-full"
                />
                <span className="flex items-center gap-1.5 text-center text-xs text-muted-foreground">
                  {qrDownloading ? <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" /> : null}
                  {t("users.subscriptionDialog.qrHint")}
                </span>
              </button>
            ) : null}

            <div className={styles.subscriptionLink}>
              <div className="flex items-center gap-2">
                <span className="text-sm font-medium">{t("users.subscriptionDialog.link")}</span>
                {linkQuery.isError ? (
                  <Badge variant="destructive" className="text-xs">
                    {t("common.error")}
                  </Badge>
                ) : subUrl ? (
                  <Badge variant="success" className="text-xs">
                    {t("common.active")}
                  </Badge>
                ) : null}
              </div>
              {linkQuery.isError && !subUrl ? (
                <div className="space-y-2 rounded-lg border border-destructive/30 bg-destructive/5 p-3 text-sm">
                  <p className="text-destructive">
                    {linkQuery.error instanceof Error
                      ? linkQuery.error.message
                      : t("users.subscriptionDialog.loadFailed")}
                  </p>
                  <Button variant="outline" size="sm" onClick={() => void linkQuery.refetch()}>
                    {t("common.retry")}
                  </Button>
                </div>
              ) : (
                <div className="flex min-w-0 items-center gap-2">
                  <Input
                    readOnly
                    dir="ltr"
                    value={loading ? t("common.loading") : subUrl}
                    className="min-w-0 flex-1 font-mono text-xs"
                    aria-label={t("users.subscriptionDialog.link")}
                  />
                  <Button
                    type="button"
                    variant="outline"
                    size="icon"
                    className="h-11 w-11 shrink-0"
                    disabled={!subUrl || loading}
                    onClick={() => void copyLink()}
                    aria-label={t("common.copy")}
                  >
                    {copied ? <Check className="h-4 w-4 text-success" /> : <Copy className="h-4 w-4" />}
                    <span className="sr-only">{t("common.copy")}</span>
                  </Button>
                </div>
              )}
              <p className="text-xs text-muted-foreground">{t("users.subscriptionDialog.tokenHint")}</p>
            </div>

            </div>
          </div>
            <div className={styles.dialogActions}>
              <Button variant="outline" onClick={() => onOpenChange(false)}>
                {t("common.close")}
              </Button>
              {canWrite ? (
                <Button
                  variant="outline"
                  disabled={regenerating || loading}
                  onClick={() => void regenerate()}
                >
                  <RefreshCw className={`me-2 h-4 w-4 ${regenerating ? "animate-spin" : ""}`} />
                  {t("users.subscriptionDialog.regenerate")}
                </Button>
              ) : null}
              <Button asChild disabled={!subUrl || loading}>
                <a href={subUrl} target="_blank" rel="noopener noreferrer">
                  {t("users.subscriptionDialog.openPortal")}
                </a>
              </Button>
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}
