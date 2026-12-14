import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const io = vi.hoisted(() => ({
  apiFetch: vi.fn(), fetch: vi.fn(), assign: vi.fn(),
  loading: vi.fn(), dismiss: vi.fn(), success: vi.fn(), error: vi.fn(),
}));
vi.mock("@/lib/api/client", () => ({
  apiFetch: io.apiFetch, apiFetchBlob: vi.fn(), apiFetchWithTotal: vi.fn(),
  ApiError: class ApiError extends Error {},
}));
vi.mock("@/lib/auth/session", () => ({ readCsrfToken: () => null }));
vi.mock("@/components/providers/i18n-provider", () => ({
  useI18n: () => ({ t: (key: string) => key }),
}));
vi.mock("sonner", () => ({ toast: {
  loading: io.loading, dismiss: io.dismiss, success: io.success, error: io.error,
} }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/dialog", () => ({
  Dialog: "section", DialogContent: "div", DialogHeader: "header", DialogTitle: "h2",
}));
vi.mock("@/components/ui/tabs", () => ({
  Tabs: "div", TabsContent: "section", TabsList: "nav", TabsTrigger: "button",
}));
import { OverviewBackupDialog } from "@/components/dashboard/overview-backup-dialog";

const jobId = "14895993-97c3-4de4-9698-9640200932fa";
const operationId = jobId.replaceAll("-", "");
const otherId = "abcdef0123456789abcdef0123456789";
const backupId = "20300102_030405";
const hint = { ui_port: 8443, path_prefix: "restored-admin" };
let view: ReactTestRenderer | undefined;
let publicPayload: unknown;
let jobFailure: number | undefined;
let admitted = true;

async function start() {
  await act(async () => { view = create(createElement(OverviewBackupDialog)); });
  await act(async () => {
    view!.root.findByProps({ type: "file" }).props.onChange({
      target: { files: [new File(["fixture"], "fixture.tar.gz")] },
    });
  });
  await act(async () => {
    view!.root.findByProps({ variant: "destructive" }).props.onClick();
    await vi.dynamicImportSettled();
  });
}

it("explains the required restore archive at the picker and refuses invalid files", async () => {
  await act(async () => { view = create(createElement(OverviewBackupDialog)); });
  const button = () => view!.root.findByProps({ variant: "destructive" });
  expect(button().props.disabled).toBe(true);
  expect(view!.root.findByProps({ id: "backup-restore-file-feedback" }).children.join("")).toBe("dashboard.backupDialog.chooseFile");
  await act(async () => { view!.root.findByProps({ type: "file" }).props.onChange({ target: { files: [new File(["fixture"], "fixture.txt")], value: "fixture.txt" } }); });
  const message = view!.root.findByProps({ id: "backup-restore-file-feedback" });
  expect(message.props.role).toBe("alert");
  expect(message.children.join("")).toBe("dashboard.backupDialog.invalidArchive");
  expect(button().props.disabled).toBe(true);
  expect(io.apiFetch).not.toHaveBeenCalled();
});

async function tick(ms: number) {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms); });
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.resetAllMocks();
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.stubGlobal("window", {
    location: { protocol: "http:", hostname: "panel.invalid", port: "3000", assign: io.assign },
    localStorage: { getItem: () => "en" },
    setTimeout,
  });
  vi.stubGlobal("fetch", io.fetch);
  admitted = true;
  jobFailure = undefined;
  publicPayload = { path_prefix: "old-admin" };
  io.fetch.mockImplementation(async () => new Response(JSON.stringify(publicPayload), {
    status: 200, headers: { "content-type": "application/json" },
  }));
  io.apiFetch.mockImplementation(async (path: string) => {
    if (path === "/system/backups/upload") return {
      id: backupId, created_at: "2030-01-02T03:04:05Z", size_bytes: 7,
      has_database: true, message: "fixture imported", ...hint,
    };
    if (path === "/system/backups/restore") return {
      job_id: jobId, status: "pending", job_type: "restore",
      ...(admitted ? { operation_id: operationId } : {}),
    };
    if (path === `/system/backups/jobs/${jobId}`) {
      if (jobFailure) throw { status: jobFailure };
      return {
        job_id: jobId, job_type: "restore", status: "completed", backup_id: backupId,
        created_at: "2030-01-02T03:04:05Z", completed_at: "2030-01-02T03:04:06Z",
        error_message: null, create_result: null,
        restore_result: { id: backupId, message: "Restore started", log_tail: "", ...hint },
      };
    }
    throw new Error(`unexpected fixture path: ${path}`);
  });
});

afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("PLAN_P4_Y09_regression operation recovery", () => {
  it("rejects a healthy old panel and accepts only this operation after completed handoff", async () => {
    await start();
    await tick(5_000);
    expect(io.assign).not.toHaveBeenCalled();
    publicPayload = { restore_operation: { operation_id: otherId, status: "completed" } };
    await tick(2_000);
    expect(io.assign).not.toHaveBeenCalled();
    publicPayload = { restore_operation: { operation_id: operationId, status: "pending" } };
    await tick(2_000);
    expect(io.assign).not.toHaveBeenCalled();
    publicPayload = { restore_operation: { operation_id: operationId, status: "completed" } };
    await tick(2_000);
    expect(io.assign).toHaveBeenCalledExactlyOnceWith("http://panel.invalid:8443/restored-admin/dashboard/");
    expect(io.fetch.mock.calls.some(([url]) => String(url).includes(`restore_operation_id=${operationId}`))).toBe(true);
  });

  it("recovers a missing admitted job only after matching operation completion", async () => {
    jobFailure = 404;
    await start();
    await tick(6_000);
    expect(io.assign).not.toHaveBeenCalled();
    expect(io.error).not.toHaveBeenCalled();
    publicPayload = { restore_operation: { operation_id: operationId, status: "completed" } };
    await tick(4_000);
    expect(io.assign).toHaveBeenCalledExactlyOnceWith("http://panel.invalid:8443/restored-admin/dashboard/");
  });

  it("does not promote rollback or failure to restore success", async () => {
    publicPayload = { restore_operation: { operation_id: operationId, status: "failed" } };
    await start();
    await tick(1_000);
    expect(io.assign).not.toHaveBeenCalled();
    expect(io.error).toHaveBeenCalled();
  });

  it.each([403, 404])("keeps an unbound job HTTP %s terminal", async (status) => {
    admitted = false;
    jobFailure = status;
    await start();
    await tick(1_000);
    expect(io.assign).not.toHaveBeenCalled();
    expect(io.fetch).not.toHaveBeenCalled();
    expect(io.error).toHaveBeenCalled();
  });

  it("does not navigate for an opaque or unreadable response", async () => {
    io.fetch.mockImplementation(async () => ({ ok: false, type: "opaque", status: 0 }));
    await start();
    await tick(5_000);
    expect(io.assign).not.toHaveBeenCalled();
  });
});
