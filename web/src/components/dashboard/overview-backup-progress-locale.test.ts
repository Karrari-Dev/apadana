import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
const io = vi.hoisted(() => ({
  apiFetch: vi.fn(), apiFetchBlob: vi.fn(), download: vi.fn(),
  loading: vi.fn(), dismiss: vi.fn(), success: vi.fn(), error: vi.fn(),
}));
vi.mock("@/lib/api/client", () => ({
  apiFetch: io.apiFetch, apiFetchBlob: io.apiFetchBlob, apiFetchWithTotal: vi.fn(),
  ApiError: class ApiError extends Error {},
}));
vi.mock("@/lib/auth/session", () => ({ readCsrfToken: () => null }));
vi.mock("@/components/providers/i18n-provider", async () => {
  const { t } = await import("@/lib/i18n");
  return { useI18n: () => ({ locale: "fa", t: (key: string, vars?: Record<string, string | number>) => t("fa", key, vars) }) };
});
vi.mock("@/lib/download", () => ({ downloadBlob: io.download }));
vi.mock("@/lib/wait-for-ui", () => ({
  buildPanelOrigin: vi.fn(), buildPanelPath: vi.fn(), currentBrowserPort: () => 3000,
  uniquePorts: (...ports: number[]) => ports, waitForPanelReconnect: async () => ({ ready: false }),
}));
vi.mock("react-dom", () => ({ createPortal: (child: unknown) => child }));
vi.mock("sonner", () => ({ toast: { loading: io.loading, dismiss: io.dismiss, success: io.success, error: io.error } }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/dialog", () => ({ Dialog: "section", DialogContent: "div", DialogHeader: "header", DialogTitle: "h2" }));
vi.mock("@/components/ui/tabs", () => ({ Tabs: "div", TabsContent: "section", TabsList: "nav", TabsTrigger: "button" }));
import { OverviewBackupDialog } from "@/components/dashboard/overview-backup-dialog";
import { STORAGE_KEY, t } from "@/lib/i18n";
import { PANEL_BACKUP_JOB_POLL_MS } from "@/lib/panel-backup-jobs";

const jobId = "14895993-97c3-4de4-9698-9640200932fa";
const backup = { id: "20300102_030405", created_at: "2030-01-02T03:04:05Z", size_bytes: 7, has_database: true, message: "fixture" };
let view: ReactTestRenderer | undefined;
let jobType: "create" | "restore";
let polls: number;
function labels() { return io.loading.mock.calls.map(([label]) => label as string); }
async function tick() { await act(async () => { await vi.advanceTimersByTimeAsync(PANEL_BACKUP_JOB_POLL_MS); }); }
async function mount() { await act(async () => { view = create(createElement(OverviewBackupDialog)); }); }
beforeEach(() => {
  vi.useFakeTimers(); vi.resetAllMocks(); polls = 0;
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.stubGlobal("window", { localStorage: { getItem: (key: string) => key === STORAGE_KEY ? "fa" : null } });
  vi.stubGlobal("document", { body: {} });
  io.apiFetchBlob.mockResolvedValue(new Blob(["fixture"]));
  io.apiFetch.mockImplementation(async (path: string) => {
    if (path === "/system/backups/upload") return backup;
    if (path === "/system/backups/create" || path === "/system/backups/restore") return {
      job_id: jobId, job_type: jobType, status: "pending", operation_id: jobId.replaceAll("-", ""),
    };
    if (path === `/system/backups/jobs/${jobId}`) {
      const status = ["pending", "running", "completed"][polls++];
      if (!status) throw new Error("fixture polled past completion");
      return {
        job_id: jobId, job_type: jobType, status, backup_id: backup.id,
        error_message: null, created_at: backup.created_at, completed_at: null,
        create_result: status === "completed" && jobType === "create" ? backup : null,
        restore_result: status === "completed" && jobType === "restore" ? { id: backup.id, message: "Restore started", log_tail: "" } : null,
      };
    }
    throw new Error(`unexpected fixture path ${path}`);
  });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined; vi.useRealTimers(); vi.unstubAllGlobals();
});

describe("PLAN_C16_F05_regression Persian active consumer", () => {
  it("keeps actual create phase callbacks Persian in the loading toast and completes download", async () => {
    jobType = "create"; await mount();
    await act(async () => {
      view!.root.findByProps({ disabled: false, className: "w-full min-w-0" }).props.onClick();
      await vi.dynamicImportSettled();
    });
    await tick(); await tick();
    expect(polls).toBe(3);
    expect(labels()[0]).toBe(t("fa", "dashboard.backupDialog.preparing"));
    expect(labels()).toHaveLength(5);
    for (const label of labels().slice(1, 4)) expect(label).toMatch(/[\u0600-\u06ff]/);
    expect(io.download).toHaveBeenCalledOnce();
    expect(io.success).toHaveBeenCalledWith(t("fa", "dashboard.backupDialog.downloaded"));
    expect(io.error).not.toHaveBeenCalled();
  });
  it("keeps actual restore callbacks Persian in toast and visible overlay state", async () => {
    jobType = "restore"; await mount();
    await act(async () => {
      view!.root.findByProps({ type: "file" }).props.onChange({ target: { files: [new File(["fixture"], "fixture.tar.gz")] } });
    });
    await act(async () => {
      view!.root.findByProps({ variant: "destructive" }).props.onClick();
      await vi.dynamicImportSettled();
    });
    for (let phase = 0; phase < 2; phase++) {
      const label = labels().at(-1)!;
      expect(label).toMatch(/[\u0600-\u06ff]/);
      const overlay = view!.root.findByProps({ role: "alertdialog" });
      expect(overlay.findAllByType("p").some(node => node.children.join("") === label)).toBe(true);
      if (phase === 0) await tick();
    }
    await tick();
    expect(polls).toBe(3);
    for (const label of labels().slice(1)) expect(label).toMatch(/[\u0600-\u06ff]/);
    expect(io.error).toHaveBeenCalledWith(t("fa", "dashboard.backupDialog.restoreStillRunning"), expect.any(Object));
    expect(io.success).not.toHaveBeenCalled();
  });
});
