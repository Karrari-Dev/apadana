"use client";

import { useRef, useState } from "react";
import { createPortal } from "react-dom";
import { ArchiveRestore, Database, Download, Loader2, Upload } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useI18n } from "@/components/providers/i18n-provider";
import { ApiError } from "@/lib/api/client";
import { systemApi } from "@/lib/api/endpoints";
import { downloadBlob } from "@/lib/download";
import type { PanelBackupRestoreResult } from "@/types/api";
import shellStyles from "@/components/layout/panel-shell.module.css";
import {
  buildPanelOrigin,
  buildPanelPath,
  currentBrowserPort,
  uniquePorts,
  waitForPanelReconnect,
} from "@/lib/wait-for-ui";

function isBackupArchive(file: File): boolean {
  const name = file.name.toLowerCase();
  return name.endsWith(".tar.gz") || name.endsWith(".tgz");
}

export function BackupRestoreProgress({ status }: { status: string | null }) {
  const { t } = useI18n();
  if (typeof document === "undefined") return null;
  return createPortal(
    <div
      className="fixed inset-0 z-[20000] flex items-center justify-center bg-black/40 px-4"
      role="alertdialog"
      aria-live="assertive"
      aria-busy="true"
      aria-label={t("dashboard.backupDialog.restoreProgress")}
    >
      <div data-restore-progress-card className={`glass-popover apd-neo-tokens ${shellStyles.dialog} w-full max-w-md px-6 py-8 text-center`}>
        <p className="mb-4 text-xs font-semibold tracking-[0.14em] text-muted-foreground">APADANA</p>
        <Loader2 className="mx-auto mb-4 h-8 w-8 animate-spin text-[var(--panel-red)]" />
        <h2 className="text-lg font-semibold text-foreground">{t("dashboard.backupDialog.restoreProgress")}</h2>
        <p className="mt-2 text-sm leading-relaxed text-muted-foreground">
          {status || t("dashboard.backupDialog.restoreProgressDesc")}
        </p>
      </div>
    </div>,
    document.body,
  );
}

export function OverviewBackupDialog() {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [restoring, setRestoring] = useState(false);
  const [restoreStatus, setRestoreStatus] = useState<string | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [invalidArchive, setInvalidArchive] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);

  async function handleExport() {
    setExporting(true);
    const toastId = toast.loading(t("dashboard.backupDialog.preparing"));
    try {
      const result = await systemApi.createBackup((label) => {
        toast.loading(label, { id: toastId });
      });
      toast.loading(t("dashboard.backupDialog.downloading"), { id: toastId });
      const blob = await systemApi.downloadBackupById(result.id);
      const stamp = new Date(result.created_at).toISOString().replace(/[:.]/g, "-");
      downloadBlob(`apadana-panel-backup-${stamp}.tar.gz`, blob);
      toast.dismiss(toastId);
      toast.success(t("dashboard.backupDialog.downloaded"));
    } catch (e) {
      toast.dismiss(toastId);
      toast.error(e instanceof ApiError ? e.message : t("dashboard.backupDialog.failed"));
    } finally {
      setExporting(false);
    }
  }

  async function reconnectAfterRestore(targetPort: number, pathPrefix: string, operationId?: string | null) {
    if (!operationId || !/^[0-9a-f]{32}$/.test(operationId)) return false;
    const reconnect = await waitForPanelReconnect(
      uniquePorts(targetPort, currentBrowserPort(), 3000),
      300_000,
      1000,
      operationId,
    );
    if (reconnect.ready) {
      const destination = `${buildPanelOrigin(reconnect.port)}${buildPanelPath(
        pathPrefix,
        "/dashboard",
      )}`;
      window.location.assign(destination);
      return true;
    }
    return false;
  }

  async function runRestoreJob(
    start: (onProgress: (label: string) => void) => Promise<PanelBackupRestoreResult>,
    initialStatus: string,
  ) {
    setRestoring(true);
    setRestoreStatus(initialStatus);
    const toastId = toast.loading(t("dashboard.backupDialog.restoreProgress"), {
      description: t("dashboard.backupDialog.restoreProgressDesc"),
    });
    let stayOnWait = false;
    try {
      const result = await start((label) => {
        setRestoreStatus(label);
        toast.loading(label, {
          id: toastId,
          description: t("dashboard.backupDialog.restoreProgressDesc"),
        });
      });
      setRestoreStatus(t("dashboard.backupDialog.restoreProgress"));
      const targetPort = result.ui_port ?? currentBrowserPort();
      const reloaded = await reconnectAfterRestore(targetPort, result.path_prefix ?? "", result.operation_id);
      toast.dismiss(toastId);
      if (reloaded) {
        stayOnWait = true;
        return;
      }
      toast.error(t("dashboard.backupDialog.restoreStillRunning"), {
        description: t("dashboard.backupDialog.restoreStillRunningDesc", { port: targetPort }),
        duration: 15_000,
      });
    } catch (e) {
      toast.dismiss(toastId);
      toast.error(e instanceof ApiError ? e.message : t("dashboard.backupDialog.restoreFailed"));
    } finally {
      if (!stayOnWait) {
        setRestoring(false);
        setRestoreStatus(null);
      }
    }
  }

  async function handleRestore() {
    if (!file) return;
    if (!isBackupArchive(file)) {
      setInvalidArchive(true);
      return;
    }
    await runRestoreJob(
      (onProgress) => systemApi.restoreFromFile(file, onProgress),
      t("dashboard.backupDialog.uploading"),
    );
  }

  const restoreOverlay = restoring ? <BackupRestoreProgress status={restoreStatus} /> : null;

  return (
    <>
      {restoreOverlay}
      <Button
        ref={triggerRef}
        data-overview-action
        data-panel-icon-button
        variant="outline"
        size="sm"
        className="shrink-0"
        aria-label={t("dashboard.backup")}
        onClick={() => setOpen(true)}
      >
        <Database className="h-4 w-4" />
        <span className="hidden sm:inline">{t("dashboard.backup")}</span>
      </Button>

      <Dialog
        open={open}
        onOpenChange={(next) => {
          if (exporting || restoring) return;
          setOpen(next);
          if (!next) {
            setFile(null);
            setInvalidArchive(false);
            setRestoreStatus(null);
            if (fileInputRef.current) fileInputRef.current.value = "";
          }
        }}
      >
        <DialogContent
          onCloseAutoFocus={(event) => {
            if (triggerRef.current?.isConnected) {
              event.preventDefault();
              triggerRef.current.focus();
            }
          }}
          className={`apd-neo-tokens ${shellStyles.dialog} !flex app-dialog-max-h min-h-0 w-[calc(100%-1.5rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-md top-[max(0.75rem,env(safe-area-inset-top,0px))] translate-y-0 sm:top-1/2 sm:-translate-y-1/2`}
          onPointerDownOutside={(e) => {
            if (exporting || restoring) e.preventDefault();
          }}
          onEscapeKeyDown={(e) => {
            if (exporting || restoring) e.preventDefault();
          }}
        >
          <DialogHeader className="shrink-0 space-y-1.5 border-b border-border px-4 py-4 pe-11 sm:px-6">
            <DialogTitle>{t("dashboard.backupDialog.title")}</DialogTitle>
          </DialogHeader>

          <div className="min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden overscroll-contain px-4 py-4 sm:px-6">
          <Tabs defaultValue="backup" className="min-w-0">
            <TabsList className="grid h-auto w-full min-w-0 grid-cols-2 gap-1 p-1">
              <TabsTrigger
                value="backup"
                className="min-w-0 whitespace-normal px-2 py-2 text-center text-xs leading-snug sm:text-sm"
              >
                {t("dashboard.backupDialog.tabBackup")}
              </TabsTrigger>
              <TabsTrigger
                value="restore"
                className="min-w-0 whitespace-normal px-2 py-2 text-center text-xs leading-snug sm:text-sm"
              >
                {t("dashboard.backupDialog.tabRestore")}
              </TabsTrigger>
            </TabsList>

            <TabsContent value="backup" className="mt-4 min-w-0 space-y-3">
              <p className="text-muted-foreground text-sm leading-relaxed break-words">
                {t("dashboard.backupDialog.backupDesc")}
              </p>
              <Button
                className="w-full min-w-0"
                disabled={exporting || restoring}
                onClick={() => void handleExport()}
              >
                {exporting ? <Loader2 className="h-4 w-4 shrink-0 animate-spin" /> : <Download className="h-4 w-4 shrink-0" />}
                <span className="min-w-0 truncate">{t("dashboard.backupDialog.downloadBackup")}</span>
              </Button>
            </TabsContent>

            <TabsContent value="restore" className="mt-4 min-w-0 space-y-3">
              <p className="text-muted-foreground text-sm leading-relaxed break-words">
                {t("dashboard.backupDialog.restoreDesc")}
              </p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".tar.gz,.tgz,application/gzip"
                className="hidden"
                disabled={restoring}
                onChange={(e) => {
                  const next = e.target.files?.[0] ?? null;
                  if (next && !isBackupArchive(next)) {
                    setInvalidArchive(true);
                    e.target.value = "";
                    setFile(null);
                    return;
                  }
                  setInvalidArchive(false);
                  setFile(next);
                }}
              />
              <Button
                type="button"
                variant="outline"
                className="h-auto w-full min-w-0 justify-start gap-2 whitespace-normal py-2.5"
                disabled={restoring}
                aria-describedby={invalidArchive || !file ? "backup-restore-file-feedback" : undefined}
                aria-invalid={invalidArchive || undefined}
                onClick={() => fileInputRef.current?.click()}
              >
                <Upload className="h-4 w-4 shrink-0" />
                <span className="min-w-0 break-all text-start">
                  {file ? file.name : t("dashboard.backupDialog.chooseFileLabel")}
                </span>
              </Button>
              {invalidArchive || !file ? (
                <p id="backup-restore-file-feedback" role={invalidArchive ? "alert" : undefined}
                  className={invalidArchive ? "text-xs text-destructive" : "text-xs text-muted-foreground"}>
                  {t(invalidArchive ? "dashboard.backupDialog.invalidArchive" : "dashboard.backupDialog.chooseFile")}
                </p>
              ) : null}
              <Button
                variant="destructive"
                className="w-full min-w-0"
                disabled={restoring || exporting || !file}
                onClick={() => void handleRestore()}
              >
                {restoring ? (
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin" />
                ) : (
                  <ArchiveRestore className="h-4 w-4 shrink-0" />
                )}
                <span className="min-w-0 truncate">{t("dashboard.backupDialog.restore")}</span>
              </Button>
              {restoreStatus ? (
                <p className="text-muted-foreground text-sm leading-relaxed break-words">{restoreStatus}</p>
              ) : null}
            </TabsContent>
          </Tabs>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
