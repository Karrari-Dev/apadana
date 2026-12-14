import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { STORAGE_KEY, t, type Locale } from "@/lib/i18n";
import {
  PANEL_BACKUP_JOB_POLL_MS,
  waitForPanelBackupCreateJob,
  waitForPanelBackupRestoreJob,
  type PanelBackupJobProgress,
} from "@/lib/panel-backup-jobs";
import type { PanelBackupJobStatus } from "@/types/api";

const jobId = "14895993-97c3-4de4-9698-9640200932fa";
const operationId = jobId.replaceAll("-", "");
const createResult = {
  id: "20300102_030405", created_at: "2030-01-02T03:04:05Z", size_bytes: 7,
  has_database: true, message: "fixture created",
};
const restoreResult = {
  id: createResult.id, message: "Restore started", log_tail: "", ui_port: 8443, path_prefix: "restored-admin",
};
function status(kind: "create" | "restore", state: PanelBackupJobStatus["status"], error: string | null = null): PanelBackupJobStatus {
  return {
    job_id: jobId, job_type: kind, status: state, backup_id: createResult.id,
    error_message: error, created_at: createResult.created_at, completed_at: null,
    create_result: state === "completed" && kind === "create" ? createResult : null,
    restore_result: state === "completed" && kind === "restore" ? restoreResult : null,
  };
}
function locale(value: Locale) {
  vi.stubGlobal("window", { localStorage: { getItem: (key: string) => key === STORAGE_KEY ? value : null } });
}
async function sequence(kind: "create" | "restore") {
  const getStatus = vi.fn()
    .mockResolvedValueOnce(status(kind, "pending"))
    .mockResolvedValueOnce(status(kind, "running"))
    .mockResolvedValueOnce(status(kind, "completed"));
  const updates: PanelBackupJobProgress[] = [];
  const outcome = kind === "create"
    ? waitForPanelBackupCreateJob(jobId, getStatus, progress => updates.push(progress))
    : waitForPanelBackupRestoreJob(jobId, getStatus, progress => updates.push(progress), { operation_id: operationId });
  await vi.advanceTimersByTimeAsync(PANEL_BACKUP_JOB_POLL_MS * 2);
  const result = await outcome;
  expect(getStatus.mock.calls).toEqual([[jobId], [jobId], [jobId]]);
  expect(updates.map(update => update.status)).toEqual(["pending", "running", "completed"]);
  expect(result).toEqual(kind === "create" ? createResult : { ...restoreResult, operation_id: operationId });
  return updates.map(update => update.label);
}
beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); });

describe("PLAN_C16_F05_regression actual helper progress", () => {
  it.each(["create", "restore"] as const)("localizes every %s phase for Persian without changing status or result", async kind => {
    locale("fa");
    const labels = await sequence(kind);
    expect(labels).toHaveLength(3);
    if (kind === "create") expect(labels[0]).toBe(t("fa", "dashboard.backupDialog.preparing"));
    else expect(labels.slice(1)).toEqual([t("fa", "dashboard.backupDialog.restoreProgress"), t("fa", "dashboard.backupDialog.restoreProgress")]);
    for (const label of labels) {
      expect(label).toMatch(/[\u0600-\u06ff]/);
      expect(label).not.toMatch(/Preparing backup|Backup in progress|Backup ready|Starting restore|Restore in progress/);
    }
  });
  it.each(["create", "restore"] as const)("retains English %s labels as a control", async kind => {
    locale("en");
    expect(await sequence(kind)).toEqual(kind === "create"
      ? ["Preparing backup…", "Backup in progress…", "Backup ready"]
      : ["Starting restore…", "Restore in progress…", "Restore in progress…"]);
  });
  it.each(["create", "restore"] as const)("localizes %s failure prefix but preserves diagnostic and rejection", async kind => {
    locale("fa");
    const updates: PanelBackupJobProgress[] = [];
    const diagnostic = "fixture-disk-full";
    const getStatus = vi.fn().mockResolvedValue(status(kind, "failed", diagnostic));
    const outcome = kind === "create"
      ? waitForPanelBackupCreateJob(jobId, getStatus, progress => updates.push(progress))
      : waitForPanelBackupRestoreJob(jobId, getStatus, progress => updates.push(progress));
    await expect(outcome).rejects.toThrow(diagnostic);
    expect(updates).toHaveLength(1);
    expect(updates[0].status).toBe("failed");
    expect(updates[0].label).toContain(diagnostic);
    expect(updates[0].label).toMatch(/[\u0600-\u06ff]/);
  });
  it("localizes actual restore outage progress while preserving admitted operation handoff", async () => {
    locale("fa");
    const updates: PanelBackupJobProgress[] = [];
    const getStatus = vi.fn().mockRejectedValue({ status: 503 });
    const outcome = waitForPanelBackupRestoreJob(jobId, getStatus, progress => updates.push(progress), {
      operation_id: operationId, ui_port: 8443, path_prefix: "restored-admin",
    });
    await vi.advanceTimersByTimeAsync(PANEL_BACKUP_JOB_POLL_MS);
    expect(await outcome).toMatchObject({
      id: jobId, operation_id: operationId, message: "Restore handed off", log_tail: "",
      ui_port: 8443, path_prefix: "restored-admin",
    });
    expect(updates).toHaveLength(2);
    for (const update of updates) {
      expect(update.status).toBe("running");
      expect(update.label).toMatch(/[\u0600-\u06ff]/);
    }
  });
  it("does not turn a terminal authorization error into progress or success", async () => {
    locale("fa");
    const onProgress = vi.fn();
    await expect(waitForPanelBackupRestoreJob(jobId, vi.fn().mockRejectedValue({ status: 403 }), onProgress))
      .rejects.toEqual({ status: 403 });
    expect(onProgress).not.toHaveBeenCalled();
  });
});

