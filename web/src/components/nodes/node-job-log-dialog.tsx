"use client";

import { useEffect, useRef, useState } from "react";
import { Ban, CheckCircle2, Loader2, XCircle } from "lucide-react";
import { nodesApi } from "@/lib/api/endpoints";
import { ApiError } from "@/lib/api/client";
import { useI18n } from "@/components/providers/i18n-provider";
import { NodeJobOutput } from "@/components/nodes/node-job-output";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import type { NodeJobStatus, NodeProvisionStatus } from "@/types/api";
import shellStyles from "@/components/layout/panel-shell.module.css";
import userStyles from "@/components/users/users.module.css";

const POLL_MS = 1200;

export function NodeJobLogDialog({
  jobId,
  onClose,
  onCancel,
}: {
  jobId: string | null;
  onClose: () => void;
  onCancel: (jobId: string) => Promise<void>;
}) {
  const { t } = useI18n();
  const [status, setStatus] = useState<NodeProvisionStatus | null>(null);
  const [missing, setMissing] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const logRef = useRef<HTMLPreElement>(null);
  const settledRef = useRef(false);

  useEffect(() => {
    if (!jobId) {
      setStatus(null);
      setMissing(false);
      setCancelling(false);
      settledRef.current = false;
      return;
    }
    let timer: ReturnType<typeof setTimeout> | null = null;
    let stopped = false;
    settledRef.current = false;
    setMissing(false);
    setCancelling(false);

    async function poll(id: string) {
      try {
        const next = await nodesApi.provisionStatus(id);
        if (stopped) return;
        if (settledRef.current && next.status === "running") return;
        setStatus(next);
        if (next.status === "running") {
          timer = setTimeout(() => void poll(id), POLL_MS);
        } else {
          settledRef.current = true;
        }
      } catch (err) {
        if (stopped) return;
        if (err instanceof ApiError && (err.status === 404 || err.status === 401 || err.status === 403)) {
          settledRef.current = true;
          setMissing(true);
          return;
        }
        timer = setTimeout(() => void poll(id), POLL_MS);
      }
    }

    void poll(jobId);
    return () => {
      stopped = true;
      if (timer) clearTimeout(timer);
    };
  }, [jobId]);

  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight });
  }, [status?.log]);

  const phase: NodeJobStatus = missing ? "failed" : (status?.status ?? "running");
  const running = !missing && phase === "running";

  return (
    <Dialog open={jobId !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent data-users-modal="form" className={`apd-neo-tokens app-dialog-max-h min-h-0 ${shellStyles.dialog} ${userStyles.dialog}`}>
        <DialogHeader className={userStyles.dialogHeader}>
          <DialogTitle>{t("nodes.jobs.logTitle")}</DialogTitle>
          <DialogDescription>{t("nodes.jobs.logDesc")}</DialogDescription>
        </DialogHeader>
        <div className={userStyles.dialogBody}>
          <div className="flex items-start gap-2 text-sm" role="status">
            {running ? (
              <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-muted-foreground" />
            ) : null}
            {phase === "success" ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-success" />
            ) : null}
            {phase === "failed" ? (
              <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
            ) : null}
            {phase === "cancelled" ? (
              <Ban className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
            ) : null}
            <span className="min-w-0 break-words">
              {missing && t("nodes.jobs.logMissing")}
              {!missing && phase === "running" && t("nodes.jobs.logRunning")}
              {!missing && phase === "success" && t("nodes.jobs.done")}
              {!missing && phase === "failed" && (status?.error || t("nodes.jobs.failed"))}
              {!missing && phase === "cancelled" && t("nodes.jobs.cancelled")}
            </span>
          </div>
          <NodeJobOutput outputRef={logRef} log={status?.log ?? ""} waiting={t("nodes.form.waitingOutput")} />
        </div>
        <div className={userStyles.dialogActions}>
          {running && jobId ? (
            <Button
              type="button"
              variant="ghost"
              disabled={cancelling}
              onClick={() => {
                setCancelling(true);
                void onCancel(jobId)
                  .then(async () => {
                    try {
                      const next = await nodesApi.provisionStatus(jobId);
                      if (next.status !== "running") settledRef.current = true;
                      setStatus(next);
                    } catch (err) {
                      if (err instanceof ApiError && err.status === 404) {
                        settledRef.current = true;
                        setMissing(true);
                      }
                    }
                  })
                  .finally(() => setCancelling(false));
              }}
            >
              {t("nodes.jobs.cancel")}
            </Button>
          ) : null}
          <Button type="button" variant={running ? "outline" : "default"} data-panel-span={!running ? "" : undefined} onClick={onClose}>
            {running ? t("nodes.form.runInBackground") : t("nodes.form.close")}
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
