import { BULK_ACTION_JOB_POLL_MS } from "@/lib/bulk-chunks";
import { getStoredLocale, t as translate } from "@/lib/i18n";
import type {
  PanelBackupCreateResult,
  PanelBackupJobStatus,
  PanelBackupRestoreResult,
} from "@/types/api";

export const PANEL_BACKUP_JOB_POLL_MS = BULK_ACTION_JOB_POLL_MS;
const PANEL_BACKUP_CREATE_MAX_WAIT_MS = 20 * 60 * 1000;

export type PanelBackupJobProgress = {
  status: string;
  label: string;
};

function progressLabel(key: string, vars?: Record<string, string | number>): string {
  return translate(getStoredLocale(), `dashboard.backupDialog.${key}`, vars);
}

function createStatusLabel(status: PanelBackupJobStatus): string {
  if (status.status === "pending") return progressLabel("preparing");
  if (status.status === "running") return progressLabel("createProgress");
  if (status.status === "completed") return progressLabel("createReady");
  if (status.status === "failed") {
    return status.error_message
      ? progressLabel("createFailedReason", { reason: status.error_message })
      : progressLabel("failed");
  }
  return progressLabel("createProgress");
}

export async function waitForPanelBackupCreateJob(
  jobId: string,
  getJobStatus: (id: string) => Promise<PanelBackupJobStatus>,
  onProgress: (progress: PanelBackupJobProgress) => void,
): Promise<PanelBackupCreateResult> {
  const startedAt = Date.now();

  while (true) {
    if (Date.now() - startedAt > PANEL_BACKUP_CREATE_MAX_WAIT_MS) {
      throw new Error(
        "Backup is taking too long. Check this job's status before starting another backup.",
      );
    }

    const status = await getJobStatus(jobId);
    onProgress({ status: status.status, label: createStatusLabel(status) });


    if (status.status === "completed") {
      if (!status.create_result) {
        throw new Error("Backup finished without a result payload");
      }
      return status.create_result;
    }
    if (status.status === "failed") {
      throw new Error(status.error_message || "Backup failed");
    }
    await new Promise((resolve) => setTimeout(resolve, PANEL_BACKUP_JOB_POLL_MS));
  }
}

function restoreStatusLabel(status: PanelBackupJobStatus): string {
  if (status.status === "pending") return progressLabel("restoreStarting");
  if (status.status === "running") return progressLabel("restoreProgress");
  if (status.status === "completed") {
    return progressLabel("restoreProgress");
  }
  if (status.status === "failed") {
    return status.error_message
      ? progressLabel("restoreFailedReason", { reason: status.error_message })
      : progressLabel("restoreFailed");
  }
  return progressLabel("restoreProgress");
}

export function isTransientRestoreOutage(error: unknown): boolean {
  if (error && typeof error === "object" && "status" in error) {
    const status = (error as { status: unknown }).status;
    if (status === 0 || status === 502 || status === 503 || status === 504) {
      return true;
    }
  }
  const message = error instanceof Error ? error.message.toLowerCase() : "";
  return (
    message.includes("bad gateway") ||
    message.includes("service unavailable") ||
    message.includes("gateway time") ||
    message.includes("failed to fetch") ||
    message.includes("network") ||
    message.includes("offline") ||
    message.includes("timed out")
  );
}

export async function waitForPanelBackupRestoreJob(
  jobId: string,
  getJobStatus: (id: string) => Promise<PanelBackupJobStatus>,
  onProgress: (progress: PanelBackupJobProgress) => void,
  connectHint?: Pick<PanelBackupRestoreResult, "ui_port" | "path_prefix" | "operation_id">,
): Promise<PanelBackupRestoreResult> {
  const operationId = /^[0-9a-f]{32}$/.test(connectHint?.operation_id ?? "")
    ? connectHint!.operation_id! : undefined;
  const startedAt = Date.now();
  let lastResult: PanelBackupRestoreResult | null = null;
  let outageStarted: number | null = null;

  while (true) {
    if (Date.now() - startedAt > PANEL_BACKUP_CREATE_MAX_WAIT_MS) {
      if (lastResult) return lastResult;
      throw new Error(
        "Restore is taking too long. Check the operation status and panel on the expected port.",
      );
    }

    try {
      const status = await getJobStatus(jobId);
      outageStarted = null;
      onProgress({ status: status.status, label: restoreStatusLabel(status) });


      if (status.status === "completed") {
        if (!status.restore_result) {
          throw new Error("Restore finished without a result payload");
        }
        lastResult = status.restore_result;
        return {
          ...status.restore_result,
          operation_id: operationId,
          ui_port: status.restore_result.ui_port ?? connectHint?.ui_port,
          path_prefix: status.restore_result.path_prefix ?? connectHint?.path_prefix,
        };
      }
      if (status.status === "failed") {
        throw new Error(status.error_message || "Restore failed");
      }
    } catch (error) {
      const admittedMissingJob = operationId && error && typeof error === "object"
        && "status" in error && error.status === 404;
      if (!admittedMissingJob && !isTransientRestoreOutage(error)) {
        throw error;
      }
      onProgress({
        status: "running",
        label: progressLabel("restoreProgress"),
      });
      if (lastResult) return lastResult;
      if (outageStarted === null) outageStarted = Date.now();
      if (Date.now() - outageStarted >= PANEL_BACKUP_JOB_POLL_MS) {
        return {
          id: jobId,
          operation_id: operationId,
          message: "Restore handed off",
          log_tail: "",
          ui_port: connectHint?.ui_port,
          path_prefix: connectHint?.path_prefix,
        };
      }
    }
    await new Promise((resolve) => setTimeout(resolve, PANEL_BACKUP_JOB_POLL_MS));
  }
}
