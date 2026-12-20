import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Node, NodeProvisionStatus } from "@/types/api";
import { ApiError } from "@/lib/api/client";

const api = vi.hoisted(() => ({ sshIdentity: vi.fn(), provision: vi.fn(), manual: vi.fn(), reconnect: vi.fn(), updateAgent: vi.fn(), decommission: vi.fn(), provisionStatus: vi.fn(), remove: vi.fn() }));
const jobs = vi.hoisted(() => ({ watchJob: vi.fn(), openBusyJob: vi.fn(), cancelJob: vi.fn() }));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
const context = vi.hoisted(() => ({
  t: (key: string) => key,
  setValue: undefined as undefined | ((name: string, value: unknown) => void),
}));
vi.mock("@/lib/api/endpoints", () => ({ nodesApi: api, settingsApi: { panel: async () => ({ server_address: "https://panel.example.com:8443/admin", detected_server_address: "", ui_port: 8443 }) } }));
vi.mock("@/components/nodes/node-job-provider", () => ({ useNodeJobs: () => jobs }));
vi.mock("sonner", () => ({ toast }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: context.t }) }));
vi.mock("react-hook-form", async (importOriginal) => {
  const actual = await importOriginal<typeof import("react-hook-form")>();
  return { ...actual, useForm: (...args: Parameters<typeof actual.useForm>) => {
    const form = actual.useForm(...args);
    context.setValue = (name, value) => form.setValue(name, value);
    return form;
  } };
});
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "input" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select", DialogSelectGroup: "div" }));
vi.mock("@/components/ui/dialog", () => ({
  Dialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  DialogContent: "dialog", DialogDescription: "p", DialogHeader: "header", DialogTitle: "h2",
}));
vi.mock("@/components/ui/alert-dialog", () => ({
  AlertDialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  AlertDialogAction: "button", AlertDialogCancel: "button", AlertDialogContent: "dialog",
  AlertDialogDescription: "p", AlertDialogFooter: "footer", AlertDialogHeader: "header", AlertDialogTitle: "h2",
}));
import { AddNodeDialog } from "./add-node-dialog";
import { MaintainNodeDialog } from "./maintain-node-dialog";
import { RemoveNodeDialog } from "./remove-node-dialog";

type Kind = "add" | "maintain" | "remove";
function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
const nodes: Node[] = [1, 2].map((id) => ({
  id, name: `Node ${id}`, region: "fixture", public_endpoint: "192.0.2.1", agent_endpoint: `https://node${id}.invalid`,
  status: "online", hmac_key_id: "fixture", last_heartbeat_at: null, created_at: "2030-01-01", updated_at: "2030-01-01",
}));
let view: ReactTestRenderer | undefined;
let kind: Kind;
let target: number;
let isOpen: boolean;
let action: "reconnect" | "update_agent";
let pendingPolls: Array<ReturnType<typeof deferred<NodeProvisionStatus>>>;
let submissions: Promise<unknown>[];
const done = vi.fn();
const onOpenChange = vi.fn();
const status = (state: NodeProvisionStatus["status"], job = "job-A"): NodeProvisionStatus => ({
  job_id: job, node_id: job === "job-A" ? 1 : 2, status: state,
  log: `${job} ${state} output`, error: state === "failed" ? `${job} failed` : null,
});
const request = () => kind === "add" ? api.provision : kind === "remove" ? api.decommission : action === "update_agent" ? api.updateAgent : api.reconnect;
function element() {
  if (kind === "add") return createElement(AddNodeDialog, { open: isOpen, onOpenChange, onProvisioned: done });
  if (kind === "remove") return createElement(RemoveNodeDialog, { node: nodes[target - 1], open: isOpen, onOpenChange, onRemoved: done });
  return createElement(MaintainNodeDialog, { node: nodes[target - 1], action, open: isOpen, onOpenChange, onDone: done });
}
async function mount(next: Kind) {
  kind = next; target = 1; isOpen = true; action = "reconnect";
  await act(async () => { view = create(element()); });
}
async function update(next: { open?: boolean; target?: number; action?: "reconnect" | "update_agent" }) {
  if (next.open !== undefined) isOpen = next.open;
  if (next.target !== undefined) target = next.target;
  if (next.action !== undefined) action = next.action;
  await act(async () => { view!.update(element()); });
}
async function reopen() {
  await update({ open: false });
  await update({ open: true, target: kind === "add" ? 1 : 2 });
}
const forms = () => view!.root.findAllByType("form");
const output = () => JSON.stringify(view!.toJSON());
async function submit(expected: ReturnType<typeof request> | false = request()) {
  await act(async () => {
    for (const [name, value] of Object.entries({ name: "Fixture", region: "fixture", protocols: ["wireguard"], sshHost: "192.0.2.1", sshPassword: "FixturePassword34" })) {
      context.setValue!(name, value);
    }
  });
  expect(forms()).toHaveLength(1);
  await act(async () => {
    const promise = forms()[0].props.onSubmit({ preventDefault() {}, persist() {} });
    submissions.push(promise);
    for (let i = 0; i < 12; i++) await Promise.resolve();
  });
  if (expected !== false) expect(expected).toHaveBeenCalled();
}
async function tick() { await act(async () => { await vi.advanceTimersByTimeAsync(1200); }); }
async function settle(value: NodeProvisionStatus | Error, index = pendingPolls.length - 1) {
  await act(async () => {
    if (value instanceof Error) pendingPolls[index].reject(value);
    else pendingPolls[index].resolve(value);
    for (let i = 0; i < 5; i++) await Promise.resolve();
  });
}
async function click(text: string, event: unknown = undefined) {
  const found = view!.root.findAll((n) => n.type === "button" && n.props.children === text);
  expect(found).toHaveLength(1);
  expect(found[0].props.disabled).not.toBe(true);
  await act(async () => { found[0].props.onClick(event); });
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.useFakeTimers();
  vi.resetAllMocks();
  api.sshIdentity.mockResolvedValue({host:"192.0.2.17",port:2222,changed:false,fingerprint:"SHA256:fixture",previous_fingerprints:[]});
  pendingPolls = []; submissions = [];
  for (const starter of [api.provision, api.reconnect, api.updateAgent, api.decommission]) starter.mockResolvedValue({ job_id: "job-A" });
  api.provisionStatus.mockImplementation(() => {
    const pending = deferred<NodeProvisionStatus>(); pendingPolls.push(pending); return pending.promise;
  });
  jobs.openBusyJob.mockResolvedValue(false);
  jobs.cancelJob.mockResolvedValue(undefined);
  api.remove.mockResolvedValue(undefined);
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  vi.clearAllTimers();
  vi.useRealTimers();
});

describe("C01-F28 node dialog generation", () => {
  for (const entry of ["add", "maintain", "remove"] as const) {
    for (const incoming of ["success", "running", "failed"] as const) {
      it(`${entry}: ignores old ${incoming} poll after close and reopen`, async () => {
        await mount(entry); await submit(); await tick();
        expect(api.provisionStatus).toHaveBeenCalledExactlyOnceWith("job-A");
        await reopen();
        await settle(status(incoming));
        expect(forms()).toHaveLength(1);
        expect(output()).not.toContain("job-A");
        expect(done).not.toHaveBeenCalled();
        await tick();
        expect(api.provisionStatus).toHaveBeenCalledOnce();
      });
    }
    it(`${entry}: ignores old poll rejection after reopen`, async () => {
      await mount(entry); await submit(); await tick(); await reopen();
      await settle(new Error("old request failed"));
      await tick();
      expect(forms()).toHaveLength(1);
      expect(api.provisionStatus).toHaveBeenCalledOnce();
      expect(done).not.toHaveBeenCalled();
    });
    it(`${entry}: ignores old success while closed`, async () => {
      await mount(entry); await submit(); await tick(); await update({ open: false });
      await settle(status("success"));
      expect(done).not.toHaveBeenCalled();
    });
    it(`${entry}: ignores old running poll after unmount`, async () => {
      await mount(entry); await submit(); await tick();
      await act(async () => { view!.unmount(); }); view = undefined;
      await settle(status("running")); await tick();
      expect(api.provisionStatus).toHaveBeenCalledOnce();
      expect(done).not.toHaveBeenCalled();
    });
    for (const incoming of ["running", "success", "failed", "cancelled"] as const) {
      it(`${entry}: accepts current ${incoming} poll`, async () => {
        await mount(entry); await submit(); await tick();
        await settle(status(incoming));
        expect(output()).toContain(`job-A ${incoming} output`);
        if (incoming === "running") {
          await tick(); expect(api.provisionStatus).toHaveBeenCalledTimes(2);
          expect(done).not.toHaveBeenCalled();
        } else {
          expect(forms()).toHaveLength(0);
          expect(done).toHaveBeenCalledTimes(entry === "maintain" && incoming !== "success" ? 0 : 1);
          await tick(); expect(api.provisionStatus).toHaveBeenCalledOnce();
        }
      });
    }
    for (const result of ["resolve", "reject"] as const) {
      it(`${entry}: drops late start ${result} after reopen`, async () => {
        await mount(entry);
        const pending = deferred<{ job_id: string }>(); request().mockReturnValueOnce(pending.promise);
        await submit(); await reopen();
        await act(async () => {
          if (result === "resolve") pending.resolve({ job_id: "job-A" }); else pending.reject(new Error("old start failed"));
          await Promise.all(submissions);
        });
        expect(forms()).toHaveLength(1);
        expect(toast.error).not.toHaveBeenCalled();
        await tick(); expect(api.provisionStatus).not.toHaveBeenCalled();
      });
    }
    it(`${entry}: does not close a new form when old busy-job lookup resolves`, async () => {
      await mount(entry);
      const busy = deferred<boolean>(); jobs.openBusyJob.mockReturnValueOnce(busy.promise);
      request().mockRejectedValueOnce(new ApiError("already running", 409));
      await submit(); expect(jobs.openBusyJob).toHaveBeenCalledOnce();
      await reopen();
      await act(async () => { busy.resolve(true); await Promise.all(submissions); });
      expect(onOpenChange).not.toHaveBeenCalled();
      expect(forms()).toHaveLength(1);
    });
    it(`${entry}: does not poll old job after delayed cancellation`, async () => {
      await mount(entry); await submit();
      const cancel = deferred<void>(); jobs.cancelJob.mockReturnValueOnce(cancel.promise);
      await click("nodes.jobs.cancel");
      expect(jobs.cancelJob).toHaveBeenCalledExactlyOnceWith("job-A");
      await reopen();
      await act(async () => { cancel.resolve(); });
      expect(api.provisionStatus).not.toHaveBeenCalled();
      expect(forms()).toHaveLength(1);
    });
    it(`${entry}: retains bounded current-poll failure behavior`, async () => {
      await mount(entry); await submit();
      for (let n = 0; n < 15; n++) { await tick(); await settle(new Error("current transport failed")); }
      expect(output()).toContain(`nodes.${entry}.pollLost`);
      expect(done).toHaveBeenCalledTimes(entry === "maintain" ? 0 : 1);
      await tick(); expect(api.provisionStatus).toHaveBeenCalledTimes(15);
    });
  }
  for (const entry of ["maintain", "remove"] as const) {
    it(`${entry}: invalidates a poll when target changes without closing`, async () => {
      await mount(entry); await submit(); await tick(); await update({ target: 2 });
      await settle(status("success"));
      expect(forms()).toHaveLength(1);
      expect(done).not.toHaveBeenCalled();
    });
  }
  it("maintain: updates the selected node without submitting a new panel address", async () => {
    await mount("maintain");
    await update({ action: "update_agent", target: 2 });
    expect(view!.root.findAllByProps({ id: "maintain-panel-api" })).toHaveLength(0);
    await submit();
    expect(api.updateAgent).toHaveBeenCalledExactlyOnceWith(2, { ssh: expect.objectContaining({ host: "192.0.2.1" }) });
    expect(api.reconnect).not.toHaveBeenCalled();
  });
  it("maintain: invalidates a poll when action changes without closing", async () => {
    await mount("maintain"); await submit(); await tick(); await update({ action: "update_agent" });
    await settle(status("success"));
    expect(forms()).toHaveLength(1); expect(done).not.toHaveBeenCalled();
  });
  for (const result of ["resolve", "reject"] as const) {
    it(`remove: drops panel-only ${result} callback after target changes`, async () => {
      await mount("remove");
      const pending = deferred<void>(); api.remove.mockReturnValueOnce(pending.promise);
      await click("nodes.remove.panelOnly");
      await click("nodes.remove.panelOnlyConfirm", { preventDefault() {} });
      expect(api.remove).toHaveBeenCalledExactlyOnceWith(1);
      await update({ target: 2 });
      await act(async () => {
        if (result === "resolve") pending.resolve(); else pending.reject(new Error("old remove failed"));
      });
      expect(done).not.toHaveBeenCalled(); expect(onOpenChange).not.toHaveBeenCalled();
      expect(toast.success).not.toHaveBeenCalled(); expect(toast.error).not.toHaveBeenCalled();
      expect(forms()).toHaveLength(1);
    });
  }
});

describe("fixed node API origin", () => {
  it.each(["add", "maintain"] as const)("%s shows and submits the fixed port instead of the UI port", async (entry) => {
    await mount(entry);
    expect(output()).toContain("http://panel.example.com:8000");
    await submit();
    expect(request().mock.calls[0].at(-1)).toMatchObject({
      panel_api_address: "http://panel.example.com:8000",
      panel_api_scheme: "http",
    });
  });

  it("rejects a credential-bearing address before the automatic SSH check", async () => {
    await mount("add");
    await act(async () => { context.setValue!("panelApiAddress", "http://name:password@panel.example.com"); });
    await submit(false);
    expect(output()).toContain("nodes.ssh.panelApiInvalid");
    expect(api.sshIdentity).not.toHaveBeenCalled();
    expect(api.provision).not.toHaveBeenCalled();
  });

  it("uses the same fixed origin for manual installation and keeps the selected HTTPS scheme", async () => {
    api.manual.mockResolvedValue({ token: "fixture", command: "fixture command" });
    await mount("add");
    await act(async () => {
      context.setValue!("installMode", "manual");
      context.setValue!("panelApiScheme", "https");
      context.setValue!("panelApiAddress", "http://node-api.example.com:9443/management/login");
    });
    expect(output()).toContain("https://node-api.example.com:8000");
    await submit(api.manual);
    expect(api.manual).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
      panel_api_address: "https://node-api.example.com:8000",
    }));
  });
});

it("marks whitespace-only node name, region and host inline without contacting the server", async () => {
  await mount("add");
  await act(async () => {
    for (const name of ["name", "region", "sshHost"]) context.setValue!(name, "   ");
    await forms()[0].props.onSubmit({ preventDefault() {}, persist() {} });
  });
  for (const id of ["node-name", "node-region", "ssh-host"]) {
    const field = view!.root.findByProps({ id: id + "-error" });
    expect(field.children).toEqual(["nodes.validation.required"]);
  }
  expect(api.sshIdentity).not.toHaveBeenCalled();
});

it("uses the SSH default when the optional username and ports are blank", async () => {
  await mount("add");
  api.sshIdentity.mockRejectedValueOnce(new Error("stop after identity"));
  await act(async () => {
    for (const [name, value] of Object.entries({
      name: "Fixture", region: "fixture", protocols: ["wireguard"], sshHost: "192.0.2.1",
      sshPassword: "FixturePassword34", sshPort: "", sshUsername: "", wireguardPort: "",
    })) context.setValue!(name, value);
    await forms()[0].props.onSubmit({ preventDefault() {}, persist() {} });
  });
  expect(api.sshIdentity).toHaveBeenCalledWith({ host: "192.0.2.1", port: 22 });
});
