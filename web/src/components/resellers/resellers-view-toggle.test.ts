import { readFileSync } from "node:fs";
import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { ResellerListItem } from "@/types/api";

const api = vi.hoisted(() => ({ list: vi.fn(), httpsStatus: vi.fn(), create: vi.fn(), update: vi.fn() }));
vi.mock("@/lib/api/endpoints", () => ({ resellersApi: api, nodesApi: { list: async () => [] } }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
const clipboard = vi.hoisted(() => ({ copyTextToClipboard: vi.fn() }));
vi.mock("@/lib/copy-text", () => clipboard);
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: (key: string) => key }) }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/switch", () => ({ Switch: "switch" }));
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "checkbox" }));
vi.mock("@/components/ui/badge", () => ({ Badge: "span" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select", DialogSelectGroup: "div" }));
vi.mock("@/components/ui/unit-segment", () => ({ QuantityWithUnit: "div", UnitSegment: "select" }));
vi.mock("@/components/ui/display-time-preview", () => ({ DisplayTimePreview: "span" }));
vi.mock("@/components/users/protocol-badge", () => ({ ProtocolBadge: "span" }));
vi.mock("@/components/users/bulk-progress-banner", () => ({ BulkProgressBanner: "div" }));
vi.mock("@/components/enterprise/empty-state", () => ({ EmptyState: "div" }));
vi.mock("@/components/enterprise/page-header", () => ({ PageHeader: () => null }));
vi.mock("@/components/layout/shell-heading", () => ({ ShellHeading: ({ children }: { children?: ReactNode }) => children ?? null }));
vi.mock("@/components/ui/dropdown-menu", () => ({
  DropdownMenu: ({ children }: { children: ReactNode }) => children,
  DropdownMenuContent: "div", DropdownMenuItem: "button", DropdownMenuTrigger: ({ children }: { children: ReactNode }) => children,
}));
vi.mock("@/components/ui/dialog", async () => ({
  DialogPortalContainerContext: (await import("react")).createContext<HTMLElement | null>(null),
  Dialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  DialogContent: "dialog", DialogDescription: "p", DialogHeader: "header", DialogTitle: "h2",
}));
vi.mock("@/components/ui/alert-dialog", () => ({
  AlertDialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  AlertDialogAction: "button", AlertDialogCancel: "button", AlertDialogContent: "dialog",
  AlertDialogDescription: "p", AlertDialogFooter: "footer", AlertDialogHeader: "header", AlertDialogTitle: "h2",
}));
import { ResellersPageContent } from "./resellers-page-content";

const reseller: ResellerListItem = {
  id: 1, admin_id: 7, username: "fixture-shop", is_active: true, max_users: 20,
  traffic_pool_bytes: null, cap_allocation: false, expires_at: null, expired: false,
  speed_limit_kbps: null, allowed_protocols: ["openvpn"], allowed_node_ids: [],
  note: "", last_login_at: null, created_at: "2025-01-01T00:00:00Z",
  panel_domain: "", panel_path_prefix: "", panel_port: 20443,
  panel_login_url: "https://reseller.example.test/private-auth/", panel_listening: false,
  sub_domain: "", sub_path_prefix: "", sub_port: 20444,
  stats: { user_count: 0, active_user_count: 0, usage_bytes: 0, allocated_bytes: 0, pool_exceeded: false, unlimited_user_count: 0 },
};
const stored = new Map<string, string>();
let client: QueryClient;
let view: ReactTestRenderer | undefined;
async function mount() {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity }, mutations: { retry: false } } });
  client.setQueryData(["resellers"], [reseller]);
  client.setQueryData(["resellers", "https-status"], { panel_https_locked: false });
  await act(async () => { view = create(createElement(QueryClientProvider, { client }, createElement(ResellersPageContent))); });
}
const wrappers = () => view!.root.findAll(n => (n.type === "div" || n.type === "table") && n.props["data-view"] !== undefined);
function toggle(key: string) {
  const found = view!.root.findAll(n => n.type === "button" && n.props["aria-label"] === key);
  expect(found).toHaveLength(1);
  return found[0];
}
beforeEach(() => {
  vi.resetAllMocks(); stored.clear();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const storage = { getItem: (key: string) => stored.get(key) ?? null, setItem: (key: string, value: string) => { stored.set(key, value); }, removeItem: (key: string) => { stored.delete(key); } };
  vi.stubGlobal("localStorage", storage);
  vi.stubGlobal("window", { location: { hostname: "panel.invalid", port: "" }, localStorage: storage });
  api.list.mockImplementation(async () => [reseller]);
  api.httpsStatus.mockResolvedValue({ panel_https_locked: false });
  api.create.mockResolvedValue(reseller);
  api.update.mockResolvedValue(reseller);
  clipboard.copyTextToClipboard.mockResolvedValue(undefined);
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); }); view = undefined;
  await client.cancelQueries(); client.clear(); vi.unstubAllGlobals();
});

describe("reseller required fields", () => {
  const button = (label: string, root = view!.root) => root.findAllByType("button").find(node => node.children.includes(label))!;
  const dialog = () => view!.root.findByType("dialog");
  const field = (id: string) => dialog().findAllByType("input").find(node => node.props.id === id)!;

  it("shows all truly missing create fields in place without marking blank optional limits", async () => {
    await mount();
    await act(async () => { button("resellers.create").props.onClick(); });
    await act(async () => { button("resellers.create", dialog()).props.onClick(); });
    for (const id of ["resellerUsername", "resellerPassword", "resellerPanelPort", "resellerSubPort"]) {
      expect(field(id).props["aria-invalid"]).toBe(true);
      const error = dialog().findByProps({ id: field(id).props["aria-describedby"] });
      expect(error.children.length).toBeGreaterThan(0);
    }
    expect(dialog().findByProps({ id: "resellerProtocols-error" }).children.join("")).toBe("users.form.validation.selectProtocol");
    for (const id of ["maxUsers", "trafficPool", "resellerSpeedLimit", "resellerPanelPath", "resellerSubPath", "resellerNote"]) {
      expect(field(id).props["aria-invalid"]).not.toBe(true);
    }
    expect(api.create).not.toHaveBeenCalled();
    await act(async () => { field("resellerUsername").props.onChange({ target: { value: "shop" } }); });
    expect(field("resellerUsername").props["aria-invalid"]).not.toBe(true);
    expect(field("resellerSubPort").props["aria-invalid"]).toBe(true);
  });

  it("accepts an empty edit password and optional limits but requires a date once that mode is chosen", async () => {
    await mount();
    const edit = button("resellers.edit");
    await act(async () => { edit.props.onSelect(); });
    const mode = dialog().findByProps({ id: "resellerExpiryMode" });
    await act(async () => { mode.props.onValueChange("date"); });
    await act(async () => { button("resellers.saveChanges", dialog()).props.onClick(); });
    expect(field("resellerExpiresAt").props["aria-invalid"]).toBe(true);
    expect(field("resellerNewPassword").props["aria-invalid"]).not.toBe(true);
    expect(api.update).not.toHaveBeenCalled();
    await act(async () => { mode.props.onValueChange("none"); });
    await act(async () => { button("resellers.saveChanges", dialog()).props.onClick(); });
    expect(api.update).toHaveBeenCalledWith(reseller.admin_id, expect.objectContaining({ new_password: undefined, clear_expires_at: true }));
  });
});

describe("resellers view toggle", () => {
  it("announces the selected view and preserves it when reopened", async () => {
    await mount();
    expect(toggle("common.gridView").props["aria-pressed"]).toBe(true);
    expect(toggle("common.tableView").props["aria-pressed"]).toBe(false);
    await act(async () => { toggle("common.tableView").props.onClick(); });
    expect(toggle("common.gridView").props["aria-pressed"]).toBe(false);
    expect(toggle("common.tableView").props["aria-pressed"]).toBe(true);
    await act(async () => { view!.unmount(); });
    await mount();
    expect(toggle("common.tableView").props["aria-pressed"]).toBe(true);
    await act(async () => { toggle("common.gridView").props.onClick(); });
    expect(toggle("common.gridView").props["aria-pressed"]).toBe(true);
  });

  it("opens semantic cards with labeled values, a copy action, and no printed address", async () => {
    await mount();
    expect(wrappers().map(n => [n.type, n.props["data-view"]])).toEqual([["div", "grid"]]);
    const card = view!.root.findByType("article");
    const markup = JSON.stringify(card.findAllByType("dt").map(node => node.children));
    for (const key of ["quotaUsers", "quotaTraffic", "colExpiry", "colSpeed", "quotaNodes", "quotaProtocols"]) {
      expect(markup).toContain("resellers." + key);
    }
    const rendered = JSON.stringify(view!.toJSON());
    expect(rendered).not.toContain(reseller.panel_login_url);
    expect(rendered).toContain("resellers.portClosed");
    expect(view!.root.findAllByType("button").some(node => node.props["aria-label"] === "resellers.copyAddress")).toBe(false);
    const copy = view!.root.findAllByType("button").find(node => node.children.includes("resellers.copyAddress"));
    expect(copy).toBeDefined();
    await act(async () => { copy!.props.onSelect(); });
    expect(clipboard.copyTextToClipboard).toHaveBeenCalledWith(reseller.panel_login_url);
    expect(toggle("common.gridView")).toBeDefined();
    expect(toggle("common.tableView")).toBeDefined();
  });
  it("uses the same recessed surface as Add Node for every Create and Edit section", async () => {
    await mount();
    const headings = ["account", "limits", "protocols", "nodes", "note", "endpoints"].map(key => "resellers." + key);
    const assertSections = () => {
      const dialog = view!.root.findByType("dialog");
      const sections = dialog.findAllByType("section");
      expect(sections).toHaveLength(6);
      expect(sections.map(section => section.findByType("h3").children.join(""))).toEqual(headings);
      const addNode = readFileSync(new URL("../nodes/add-node-dialog.tsx", import.meta.url), "utf8");
      expect(addNode).toContain('<section className={`${userStyles.formPanel} space-y-4`}>');
      for (const section of sections) expect(section.props.className).toMatch(/formPanel.*space-y-4/);
    };
    const create = view!.root.findAllByType("button").find(node => node.children.includes("resellers.create"));
    await act(async () => { create!.props.onClick(); });
    assertSections();
    const edit = view!.root.findAllByType("button").find(node =>
      node.children.includes("resellers.edit") && typeof node.props.onSelect === "function",
    );
    await act(async () => { edit!.props.onSelect(); });
    assertSections();
  });

  it("reveals the full address only when the reseller is edited", async () => {
    await mount();
    const edit = view!.root.findAllByType("button").find((node) =>
      node.children.includes("resellers.edit") && typeof node.props.onSelect === "function",
    );
    expect(edit).toBeDefined();
    await act(async () => { edit!.props.onSelect(); });
    const details = view!.root.findByType("dialog");
    expect(details.findAllByType("bdi").some(node => node.children.includes(reseller.panel_login_url!))).toBe(true);
  });

  it("switches to the one-line table and remembers the choice", async () => {
    await mount();
    await act(async () => { toggle("common.tableView").props.onClick(); });
    expect(wrappers().map(n => n.props["data-view"])).toEqual(["table", "table"]);
    expect(stored.get("apadana:resellers-view")).toBe("table");
    await act(async () => { toggle("common.gridView").props.onClick(); });
    expect(wrappers().map(n => n.props["data-view"])).toEqual(["grid"]);
    expect(stored.get("apadana:resellers-view")).toBe("grid");
  });
  it("opens in the view chosen last time", async () => {
    stored.set("apadana:resellers-view", "table");
    await mount();
    expect(wrappers().map(n => n.props["data-view"])).toEqual(["table", "table"]);
    expect(JSON.stringify(view!.toJSON())).not.toContain(reseller.panel_login_url);
  });
  it("shows all table details on one line, keeps address copy in the menu, and gives keyboard access to the scroller", async () => {
    stored.set("apadana:resellers-view", "table");
    await mount();
    const table = view!.root.findByType("table");
    const headers = table.findAllByType("th").filter(node => node.props.scope === "col").map(node => node.children.join(""));
    expect(headers).toEqual(["auth.username", "resellers.colStatus", "resellers.quotaUsers", "resellers.quotaTraffic", "resellers.colPool", "resellers.colExpiry", "resellers.colSpeed", "resellers.quotaNodes", "resellers.quotaProtocols", "resellers.colLastLogin", "common.actions"]);
    expect(table.findAllByType("tbody")[0].findAllByType("tr")).toHaveLength(1);
    expect(view!.root.findByProps({ role: "region", "aria-label": "resellers.title" }).props.tabIndex).toBe(0);
    const copy = table.findAllByType("button").filter(node => node.children.includes("resellers.copyAddress"));
    expect(copy).toHaveLength(1);
    await act(async () => { copy[0].props.onSelect(); });
    expect(clipboard.copyTextToClipboard).toHaveBeenCalledWith(reseller.panel_login_url);
    expect(JSON.stringify(view!.toJSON())).toContain("resellers.portClosed");
    expect(JSON.stringify(view!.toJSON())).not.toContain(reseller.panel_login_url);
  });
});
