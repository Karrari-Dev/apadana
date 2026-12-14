"use client";

import { useEffect, useState } from "react";
import { Ban, CheckCircle2, Loader2, X, XCircle } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import type { NodeJobKind, NodeJobSummary } from "@/types/api";

function kindTitle(kind: NodeJobKind, t: (key: string, vars?: Record<string, string | number>) => string): string {
  if (kind === "decommission") return t("nodes.jobs.kindRemove");
  if (kind === "reconnect") return t("nodes.jobs.kindReconnect");
  if (kind === "update_agent") return t("nodes.jobs.kindUpdate");
  return t("nodes.jobs.kindAdd");
}

function elapsedLabel(
  createdAt: string | null | undefined,
  t: (key: string, vars?: Record<string, string | number>) => string,
): string {
  if (!createdAt) return "";
  const ts = Date.parse(createdAt);
  if (Number.isNaN(ts)) return "";
  const seconds = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (seconds < 60) return t("nodes.jobs.elapsedSeconds", { count: seconds });
  return t("nodes.jobs.elapsedMinutes", { count: Math.floor(seconds / 60) });
}

export function NodeJobBanner({
  jobs,
  isStuck,
  onOpen,
  onCancel,
  onDismiss,
}: {
  jobs: NodeJobSummary[];
  isStuck: (job: NodeJobSummary) => boolean;
  onOpen: (jobId: string) => void;
  onCancel: (jobId: string) => void;
  onDismiss: (jobId: string) => void;
}) {
  const { t } = useI18n();
  const [, setTick] = useState(0);
  const visible = jobs.filter(
    (job) =>
      job.status === "running" ||
      job.status === "failed" ||
      job.status === "success" ||
      job.status === "cancelled",
  );
  const hasRunning = visible.some((job) => job.status === "running");

  useEffect(() => {
    if (!hasRunning) return;
    const timer = window.setInterval(() => setTick((n) => n + 1), 1000);
    return () => window.clearInterval(timer);
  }, [hasRunning]);

  if (visible.length === 0) return null;

  return (
    <div
      className="shrink-0 px-3 pb-2 pt-1 sm:px-4 md:px-6"
      role="status"
      aria-live="polite"
    >
      <div className="space-y-2">
        {visible.map((job) => {
          const stuck = isStuck(job);
          const running = job.status === "running";
          const title = kindTitle(job.kind, t);
          return (
            <div key={job.job_id} className="space-y-2 rounded-xl bg-[var(--apd-neo-surface)] p-3 shadow-[var(--apd-neo-field-inset)]">
              <div className="flex min-w-0 items-start gap-2">
                {running ? (
                  <Loader2
                    className={cn(
                      "mt-0.5 h-4 w-4 shrink-0",
                      stuck ? "text-warning" : "animate-spin text-muted-foreground",
                    )}
                  />
                ) : job.status === "success" ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-success" />
                ) : job.status === "cancelled" ? (
                  <Ban className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
                ) : (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
                )}
                <button
                  type="button"
                  className="min-w-0 flex-1 text-start"
                  onClick={() => onOpen(job.job_id)}
                  aria-label={`${title}. ${t("nodes.jobs.viewLog")}`}
                >
                  <p className="truncate text-sm font-medium">
                    {title}
                    {running ? ` · ${elapsedLabel(job.created_at, t)}` : ""}
                    {stuck ? ` · ${t("nodes.jobs.maybeStuck")}` : ""}
                    {job.status === "success" ? ` · ${t("nodes.jobs.done")}` : ""}
                    {job.status === "failed" ? ` · ${t("nodes.jobs.failed")}` : ""}
                    {job.status === "cancelled" ? ` · ${t("nodes.jobs.cancelled")}` : ""}
                  </p>
                  <p className="truncate font-mono text-xs text-muted-foreground">
                    {job.last_line || t("nodes.form.waitingOutput")}
                  </p>
                </button>
                {running ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="shrink-0"
                    onClick={() => void onCancel(job.job_id)}
                  >
                    {t("nodes.jobs.cancel")}
                  </Button>
                ) : (
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    className="shrink-0 px-2"
                    aria-label={t("nodes.jobs.dismiss")}
                    onClick={() => onDismiss(job.job_id)}
                  >
                    <X className="h-4 w-4" />
                  </Button>
                )}
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  className="hidden shrink-0 sm:inline-flex"
                  onClick={() => onOpen(job.job_id)}
                >
                  {t("nodes.jobs.viewLog")}
                </Button>
              </div>
              {running ? (
                <div
                  className={cn(
                    "relative h-1 overflow-hidden rounded-full",
                    stuck ? "bg-warning/25" : "bg-muted",
                  )}
                >
                  <div
                    className={cn(
                      "apadana-job-indeterminate absolute inset-y-0 w-1/3 rounded-full",
                      stuck ? "bg-warning" : "bg-accent",
                    )}
                  />
                </div>
              ) : (
                <div
                  className={cn(
                    "h-1 rounded-full",
                    job.status === "success"
                      ? "bg-success"
                      : job.status === "cancelled"
                        ? "bg-muted-foreground/40"
                        : "bg-destructive/70",
                  )}
                />
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
