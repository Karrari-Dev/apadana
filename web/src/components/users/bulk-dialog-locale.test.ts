import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer, type ReactTestInstance } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { t as translate, type Locale } from "@/lib/i18n";
import type { Node, SavedBulkTemplate } from "@/types/api";

const context = vi.hoisted(() => ({ locale: "en" as "en" | "fa" }));
const actor = vi.hoisted(() => ({ allowedProtocols: null, isReseller: false, scopeReady: true, me: undefined }));
const api = vi.hoisted(() => ({
  listBulkTemplates: vi.fn(), createBulkTemplate: vi.fn(), deleteBulkTemplate: vi.fn(),
  bulkCreate: vi.fn(), bulkAction: vi.fn(), bulkActionJob: vi.fn(),
}));
function tr(key: string, vars?: Record<string, string | number>) { return translate(context.locale, key, vars); }
vi.mock("@/lib/api/endpoints", () => ({ usersApi: api }));
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => actor }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: tr }) }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), warning: vi.fn(), error: vi.fn(), message: vi.fn() } }));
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
const node: Node = {
  id: 1, name: "Fixture Node", region: "fixture", public_endpoint: "", agent_endpoint: "",
  status: "online", hmac_key_id: "fixture", last_heartbeat_at: null,
  created_at: "2030-01-01", updated_at: "2030-01-01", is_panel_host: true,
};
const saved: SavedBulkTemplate = {
  id: 7, name: "Fixture Template", description: null, is_default: true,
  created_at: "2030-01-01", updated_at: "2030-01-01",
  template: { node_ids: [1], note: "", openvpn_enabled: true, expiry_type: "none" },
};
function text(value: ReactTestInstance | string): string {
  return typeof value === "string" ? value : value.children.map(text).join("");
}
const allText = () => text(view!.root);
function label(id: string) {
  const labels = view!.root.findAll((part) => part.type === "label" && part.props.htmlFor === id);
  expect(labels).toHaveLength(1);
  return text(labels[0]);
}
async function mount(locale: Locale, overrides: Partial<BulkOperationsDialogProps> = {}, templates: SavedBulkTemplate[] = []) {
  context.locale = locale;
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  client.setQueryData(["bulk-templates"], templates);
  api.listBulkTemplates.mockResolvedValue(templates);
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client }, createElement(BulkOperationsDialog, {
      open: true, onOpenChange: vi.fn(), selectedUserIds: [], onComplete: vi.fn(),
      assignableNodes: [node], ...overrides,
    })));
  });
}
async function change(id: string, value: string) {
  await act(async () => { view!.root.findByProps({ id }).props.onChange({ target: { value } }); });
}
async function select(id: string, value: string) {
  await act(async () => { view!.root.findByProps({ id }).props.onValueChange(value); });
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.resetAllMocks();
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  client?.clear();
  for (const write of [api.createBulkTemplate, api.deleteBulkTemplate, api.bulkCreate, api.bulkAction]) {
    expect(write).not.toHaveBeenCalled();
  }
});

describe("C21-F03 bulk dialog selected-locale copy", () => {
  for (const locale of ["fa", "en"] as const) {
    it(`${locale}: localizes the range controls and preview without changing generated names`, async () => {
      await mount(locale);
      for (const [id, key] of [
        ["bulk-create-mode", "inputMode"], ["bulk-prefix", "prefix"],
        ["bulk-start", "startNumber"], ["bulk-count", "countMax500"],
      ]) expect(label(id)).toBe(translate(locale, `users.bulkDialog.${key}`));
      const choices = view!.root.findByProps({ id: "bulk-create-mode" }).props.options;
      expect(choices.map((choice: { label: string }) => choice.label)).toEqual([
        translate(locale, "users.bulkDialog.modeRange"), translate(locale, "users.bulkDialog.modeList"),
      ]);
      expect(allText()).toContain(translate(locale, "users.bulkDialog.preview", {
        sample: "user01, user02, user10", more: translate(locale, "users.bulkDialog.previewMore", { count: 7 }),
      }));
    });
    it(`${locale}: localizes the empty saved-template strip and action labels`, async () => {
      await mount(locale);
      expect(allText()).toContain(translate(locale, "users.bulkDialog.savedTemplate"));
      expect(label("bulk-template-select")).toBe(translate(locale, "users.bulkDialog.preset"));
      expect(view!.root.findByProps({ id: "bulk-template-select" }).props.options[0].label)
        .toBe(translate(locale, "users.bulkDialog.noTemplates"));
      const buttonText = view!.root.findAllByType("button").map((part) => text(part).trim());
      for (const key of ["load", "saveCurrent"]) expect(buttonText).toContain(translate(locale, `users.bulkDialog.${key}`));
      expect(buttonText).toContain(translate(locale, "common.delete"));
    });
    it(`${locale}: localizes the template editor opened by the real toggle`, async () => {
      await mount(locale);
      const toggles = view!.root.findAllByType("button").filter((part) =>
        ["Save current", translate(locale, "users.bulkDialog.saveCurrent")].includes(text(part).trim()));
      expect(toggles).toHaveLength(1);
      await act(async () => { toggles[0].props.onClick(); });
      expect(label("bulk-template-name")).toBe(translate(locale, "users.bulkDialog.templateName"));
      expect(view!.root.findByProps({ id: "bulk-template-name" }).props.placeholder)
        .toBe(translate(locale, "users.bulkDialog.templateNamePlaceholder"));
      expect(view!.root.findAllByType("button").map((part) => text(part).trim()))
        .toContain(translate(locale, "users.bulkDialog.savePreset"));
    });
    it(`${locale}: localizes the username-list branch and retains its count`, async () => {
      await mount(locale);
      await select("bulk-create-mode", "list");
      await change("bulk-usernames", "fixture-alice\nfixture-bob");
      expect(label("bulk-usernames")).toBe(translate(locale, "users.bulkDialog.usernamesLabel"));
      expect(allText()).toContain(translate(locale, "users.bulkDialog.usernameCount", { count: 2 }));
    });
    it(`${locale}: localizes the empty placement explanation`, async () => {
      await mount(locale, { assignableNodes: [] });
      for (const key of ["nodesRequired", "nodesHint", "noNodes"]) {
        expect(allText()).toContain(translate(locale, `users.bulkDialog.${key}`));
      }
    });
    it(`${locale}: localizes panel-host/default markers without translating stored names`, async () => {
      await mount(locale, {}, [saved]);
      expect(allText()).toContain(`${node.name} ${translate(locale, "users.form.panelHost")}`);
      const options = view!.root.findByProps({ id: "bulk-template-select" }).props.options;
      expect(options[0].label).toBe(translate(locale, "users.bulkDialog.chooseTemplate"));
      expect(options[1].label).toBe(`${saved.name} ${translate(locale, "users.bulkDialog.defaultSuffix")}`);
    });
    it(`${locale}: localizes modify target/action/day controls`, async () => {
      await mount(locale, { initialTab: "modify" });
      for (const [id, key] of [["bulk-scope", "targetGroup"], ["bulk-action", "action"], ["bulk-days", "days"]]) {
        expect(label(id)).toBe(translate(locale, `users.bulkDialog.${key}`));
      }
      expect(view!.root.findByProps({ id: "bulk-days" }).props.value).toBe(30);
    });
    it(`${locale}: localizes the actual volume-action branch`, async () => {
      await mount(locale, { initialTab: "modify" });
      await select("bulk-action", "add_data_limit_gb");
      expect(label("bulk-volume-gb")).toBe(translate(locale, "users.bulkDialog.volumeGb"));
      expect(view!.root.findByProps({ id: "bulk-volume-gb" }).props.value).toBe(10);
    });
  }
});
