import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PanelBackupJobStatus, PanelBackupRestoreResult } from "@/types/api";

const adapters = vi.hoisted(() => ({ apiFetch: vi.fn() }));
vi.mock("@/lib/api/client", () => ({
  apiFetch: adapters.apiFetch,
  apiFetchBlob: vi.fn(),
  apiFetchWithTotal: vi.fn(),
  ApiError: class ApiError extends Error {},
}));
vi.mock("@/lib/auth/session", () => ({ readCsrfToken: () => null }));
import { systemApi } from "@/lib/api/endpoints";

const backupId = "20300102_030405";
const jobId = "14895993-97c3-4de4-9698-9640200932fa";
const hint = { ui_port: 8443, path_prefix: "restored-admin" };

function response(result: PanelBackupRestoreResult): PanelBackupJobStatus {
  return {
    job_id: jobId, job_type: "restore", status: "completed", backup_id: backupId,
    error_message: null, created_at: "2030-01-02T03:04:05Z",
    completed_at: "2030-01-02T03:04:06Z", create_result: null, restore_result: result,
  };
}

function arrange(status: () => unknown) {
  adapters.apiFetch.mockImplementation(async (path: string) => {
    if (path === "/system/backups/upload") return {
      id: backupId, created_at: "2030-01-02T03:04:05Z", size_bytes: 7,
      has_database: true, message: "fixture imported", ...hint,
    };
    if (path === "/system/backups/restore") return {
      job_id: jobId, status: "pending", job_type: "restore",
    };
    if (path === `/system/backups/jobs/${jobId}`) return status();
    throw new Error(`unexpected fixture path: ${path}`);
  });
}

function restore() {
  return systemApi.restoreFromFile(new File(["fixture"], "fixture.tar.gz"));
}

describe("P4-Y09 destination handoff", () => {
  beforeEach(() => { vi.useFakeTimers(); adapters.apiFetch.mockReset(); });
  afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); });

  it("retains uploaded port and prefix through the actual SDK after two outages", async () => {
    arrange(() => { throw { status: 503 }; });
    const outcome = restore().then(value => ({ value }), error => ({ error }));
    await vi.dynamicImportSettled();
    await vi.advanceTimersByTimeAsync(6_000);
    expect(await outcome).toMatchObject({ value: {
      message: "Restore handed off", ui_port: 8443, path_prefix: "restored-admin",
    } });
  });

  it("uses uploaded hints when the completed handoff omits optional destination fields", async () => {
    arrange(() => response({ id: backupId, message: "Restore started", log_tail: "" }));
    await expect(restore()).resolves.toMatchObject(hint);
  });

  it("preserves explicit completed destination including an empty prefix", async () => {
    arrange(() => response({ id: backupId, message: "Restore started", log_tail: "", ui_port: 9443, path_prefix: "" }));
    await expect(restore()).resolves.toMatchObject({ ui_port: 9443, path_prefix: "" });
  });

  it("keeps an ordinary terminal authorization failure terminal", async () => {
    arrange(() => { throw { status: 403 }; });
    await expect(restore()).rejects.toEqual({ status: 403 });
  });
});