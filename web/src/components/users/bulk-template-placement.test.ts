import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer, type ReactTestInstance } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { BulkUserCreatePayload, Node, SavedBulkTemplate } from "@/types/api";

const api = vi.hoisted(() => ({ listBulkTemplates: vi.fn(), createBulkTemplate: vi.fn(), bulkCreate: vi.fn() }));
const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn(), error: vi.fn(), message: vi.fn() }));
const actor = vi.hoisted(() => ({ allowedProtocols: null as string[] | null, isReseller: false, scopeReady: true, me: undefined }));
vi.mock("@/lib/api/endpoints", () => ({ usersApi: api }));
vi.mock("sonner", () => ({ toast }));
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => actor }));
vi.mock("@/components/providers/i18n-provider", async () => {
  const { t: translate } = await import("@/lib/i18n");
  const labels = new Set(["users.bulkDialog.saveCurrent", "users.bulkDialog.load", "users.bulkDialog.savePreset"]);
  const t = (key: string, vars?: Record<string, string | number>) => labels.has(key) ? translate("en", key, vars) : key;
  return { useI18n: () => ({ t }) };
});
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "input" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/textarea", () => ({ Textarea: "textarea" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select", DialogSelectGroup: "div" }));
vi.mock("@/components/ui/unit-segment", () => ({ QuantityWithUnit: "quantity", UnitSegment: "select" }));
vi.mock("@/components/users/bulk-progress-banner", () => ({ BulkProgressBanner: "div" }));
vi.mock("@/components/ui/tabs", () => ({ Tabs: "div", TabsContent: "section", TabsList: "div", TabsTrigger: "button" }));
vi.mock("@/components/ui/dialog", () => ({
  Dialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  DialogContent: "dialog", DialogDescription: "p", DialogHeader: "header", DialogTitle: "h2",
}));
import { BulkOperationsDialog, type BulkOperationsDialogProps } from "./bulk-operations-dialog";

let view: ReactTestRenderer | undefined;
let client: QueryClient;
let props: BulkOperationsDialogProps;
const selectedUserIds: number[] = [];
const nodes: Node[] = [1, 2].map((id) => ({
  id, name: `Node ${id}`, region: "fixture", public_endpoint: "", agent_endpoint: "", status: "online",
  hmac_key_id: "fixture", last_heartbeat_at: null, created_at: "2030-01-01", updated_at: "2030-01-01",
}));
const template = (nodeIds: number[]): SavedBulkTemplate => ({
  id: 7, name: "Template A", description: null, is_default: true,
  created_at: "2030-01-01", updated_at: "2030-01-01",
  template: {
    node_ids: nodeIds, note: "Template A note", openvpn_enabled: true, wireguard_enabled: true,
    expiry_type: "first_connection", expiry_days: 12, data_limit_bytes: 3_000_000_000,
    speed_limit_kbps: 2000, max_connections: 4,
  },
});
const button = (text: string): ReactTestInstance => {
  const found = view!.root.findAll((n) => n.type === "button" && n.props.children === text);
  expect(found).toHaveLength(1);
  return found[0];
};
const nodeCheckbox = (id: number): ReactTestInstance => {
  const label = view!.root.findAllByType("label").find((n) =>
    n.findAllByType("span").some((span) => span.children.includes(`Node ${id}`)));
  expect(label).toBeDefined();
  return label!.findByType("input");
};
async function checkNode(id: number, checked: boolean) {
  await act(async () => { nodeCheckbox(id).props.onCheckedChange(checked); });
}
async function click(text: string) {
  expect(button(text).props.disabled).not.toBe(true);
  await act(async () => { await button(text).props.onClick(); });
}
async function input(id: string, value: string) {
  await act(async () => { view!.root.findByProps({ id }).props.onChange({ target: { value } }); });
}
async function selectTemplate() {
  await act(async () => { view!.root.findByProps({ id: "bulk-template-select" }).props.onValueChange("7"); });
}
async function open(saved: SavedBulkTemplate[] = [], overrides: Partial<BulkOperationsDialogProps> = {}) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(["bulk-templates"], saved);
  api.listBulkTemplates.mockResolvedValue(saved);
  props = { open: true, onOpenChange: vi.fn(), selectedUserIds, onComplete: vi.fn(), assignableNodes: nodes, ...overrides };
  await act(async () => { view = create(createElement(QueryClientProvider, { client }, createElement(BulkOperationsDialog, props))); });
}
async function update(overrides: Partial<BulkOperationsDialogProps>) {
  props = { ...props, ...overrides };
  await act(async () => { view!.update(createElement(QueryClientProvider, { client }, createElement(BulkOperationsDialog, props))); });
}
async function arrive(saved: SavedBulkTemplate[]) {
  await act(async () => {
    client.setQueryData(["bulk-templates"], saved);
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
}
async function createUsers() {
  await click("users.bulkDialog.createCount");
  await act(async () => { await Promise.resolve(); });
}
const sent = (): BulkUserCreatePayload => api.bulkCreate.mock.calls.at(-1)![0];
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.resetAllMocks();
  actor.allowedProtocols = null;
  actor.isReseller = false;
  api.bulkCreate.mockResolvedValue({ created: 10, skipped: 0, errors: [] });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  client?.clear();
});

describe("C01-F26 saved bulk template placement", () => {
  it("restores saved destination A after explicitly loading it over selected B", async () => {
    await open();
    await checkNode(1, true);
    await input("bulk-note", "Template A note");
    await click("Save current");
    await input("bulk-template-name", "Template A");
    let saved: SavedBulkTemplate | undefined;
    api.createBulkTemplate.mockImplementation(async (payload) => {
      saved = { ...template([1]), ...payload };
      api.listBulkTemplates.mockResolvedValue([saved]);
      return saved;
    });
    await click("Save preset");
    await arrive([saved!]);
    expect(api.createBulkTemplate.mock.calls[0][0].template.node_ids).toEqual([1]);
    await checkNode(1, false);
    await checkNode(2, true);
    await input("bulk-note", "changed note");
    await selectTemplate();
    await click("Load");
    await createUsers();
    expect(api.bulkCreate).toHaveBeenCalledOnce();
    expect(sent().template?.note).toBe("Template A note");
    expect(sent().template?.node_ids).toEqual([1]);
    expect(nodeCheckbox(1).props.checked).toBe(true);
    expect(nodeCheckbox(2).props.checked).toBe(false);
    expect(toast.warning).not.toHaveBeenCalled();
  });

  it("restores default template A when templates arrive after destination B was selected", async () => {
    await open();
    await checkNode(2, true);
    await arrive([template([1])]);
    await createUsers();
    expect(sent().template).toMatchObject({ node_ids: [1], note: "Template A note", expiry_type: "first_connection", expiry_days: 12, max_connections: 4, speed_limit_kbps: 2000 });
    expect(sent().template?.data_limit_bytes).toBe(3_000_000_000);
  });

  for (const load of ["explicit", "default"] as const) {
    for (const requested of [[99], [1, 99]]) {
      it(`${load} load reconciles ${requested} and warns once without retaining B`, async () => {
        await open();
        await checkNode(2, true);
        await arrive([template(requested)]);
        if (load === "explicit") {
          await checkNode(1, false);
          await checkNode(2, true);
          toast.warning.mockClear();
          await click("Load");
        }
        expect(nodeCheckbox(2).props.checked).toBe(false);
        expect(nodeCheckbox(1).props.checked).toBe(requested.includes(1));
        expect(toast.warning).toHaveBeenCalledExactlyOnceWith("users.bulkDialog.nodesUnavailable");
        await input("bulk-note", "unrelated edit");
        expect(toast.warning).toHaveBeenCalledOnce();
        await createUsers();
        if (requested.includes(1)) {
          expect(sent().template?.node_ids).toEqual([1]);
        } else {
          expect(api.bulkCreate).not.toHaveBeenCalled();
          expect(view!.root.findByProps({ id: "bulk-node-selection-error" }).children).toEqual(["users.bulkDialog.selectNode"]);
        }
      });
    }
  }

  it("waits for the actual node catalog before pruning a default template", async () => {
    await open([template([1])], { assignableNodes: [], assignableNodesReady: false });
    expect(button("users.bulkDialog.createCount").props.disabled).toBe(true);
    expect(toast.warning).not.toHaveBeenCalled();
    await update({ assignableNodes: nodes, assignableNodesReady: true });
    expect(nodeCheckbox(1).props.checked).toBe(true);
    expect(toast.warning).not.toHaveBeenCalled();
    await createUsers();
    expect(sent().template?.node_ids).toEqual([1]);
  });

  it("treats a successfully loaded empty node catalog as unavailable, with no substitute", async () => {
    await open([template([1])], { assignableNodes: [], assignableNodesReady: false });
    await update({ assignableNodesReady: true });
    expect(toast.warning).toHaveBeenCalledExactlyOnceWith("users.bulkDialog.nodesUnavailable");
    await createUsers();
    expect(api.bulkCreate).not.toHaveBeenCalled();
    expect(view!.root.findByProps({ id: "bulk-node-selection-error" }).children).toEqual(["users.bulkDialog.selectNode"]);
  });

  it("keeps user placement edits after the default template was applied once", async () => {
    await open([template([1])]);
    await checkNode(1, false);
    await checkNode(2, true);
    await arrive([template([1])]);
    await createUsers();
    expect(sent().template?.node_ids).toEqual([2]);
  });

  it("keeps explicit-load protocol permissions and the existing reseller default policy", async () => {
    actor.isReseller = true;
    actor.allowedProtocols = ["wireguard"];
    await open([template([1])]);
    await createUsers();
    expect(api.bulkCreate).not.toHaveBeenCalled();
    await click("Load");
    await createUsers();
    expect(sent().template).toMatchObject({ node_ids: [1], openvpn_enabled: false, wireguard_enabled: true });
  });
});
