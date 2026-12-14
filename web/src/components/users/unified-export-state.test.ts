
import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Node, User } from "@/types/api";
import { ApiError } from "@/lib/api/client";
import { userExportNodesKey } from "@/lib/export-prefetch";

const api = vi.hoisted(() => ({ nodes: vi.fn(), export: vi.fn(), resync: vi.fn() }));
const downloads = vi.hoisted(() => ({ downloadText: vi.fn(), downloadQrPng: vi.fn() }));
const labels = vi.hoisted(() => ({ t: (key: string) => key }));
vi.mock("@/lib/api/endpoints", () => ({ usersApi: { listNodes: api.nodes, exportOpenVpn: api.export, resyncNode: api.resync } }));
vi.mock("@/lib/download", () => downloads);
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => ({ allowedProtocols: null }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => labels }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/enterprise/copy-button", () => ({ CopyButton: "copy" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select" }));
vi.mock("@/components/ui/skeleton", () => ({ Skeleton: () => createElement("div", { "data-skeleton": true }) }));
vi.mock("@/components/ui/tabs", () => ({ Tabs: "div", TabsList: "div", TabsTrigger: "button", TabsContent: "div" }));
vi.mock("@/components/users/wireguard-qr", () => ({ WireGuardQr: () => null }));
vi.mock("@/components/ui/dialog", () => ({
  Dialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  DialogContent: "dialog", DialogHeader: "header", DialogTitle: "h2", DialogDescription: "p",
}));
import { UnifiedExportModal } from "./unified-export-modal";

const user: User = {
  id: 1, username: "private-export-user", note: null, tags: [],
  openvpn_enabled: true, wireguard_enabled: false, anyconnect_enabled: false, l2tp_ipsec_enabled: false,
  data_limit_bytes: null, data_limit_mb: null, speed_limit_kbps: 1000, max_connections: 1,
  connection_limit_mode: "strict", start_date: null, expiry_date: null, disabled_until: null,
  grace_until: null, is_active: true, created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
  usage_rx_bytes: 0, usage_tx_bytes: 0, usage_bytes: 0, expiry_on_first_connect: false, expiry_duration_days: null,
};
const node: Node = {
  id: 7, name: "private-node", region: "fixture", public_endpoint: "192.0.2.1", agent_endpoint: "http://192.0.2.1:8090",
  status: "online", hmac_key_id: "fixture", last_heartbeat_at: null,
  created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
};
let client: QueryClient;
let view: ReactTestRenderer | undefined;
const visible = () => JSON.stringify(view!.toJSON());
const skeletons = () => view!.root.findAll((item) => item.type === "div" && item.props["data-skeleton"]);
async function flush() {
  for (let turn = 0; turn < 3; turn++) await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
}
async function mount(override: Partial<User> = {}) {
  const activeClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  client = activeClient;
  await act(async () => { view = create(createElement(QueryClientProvider, { client: activeClient },
    createElement(UnifiedExportModal, { user: { ...user, ...override }, open: true, onOpenChange: vi.fn() }))); });
  await flush();
}
function button(label: string) {
  const buttons = view!.root.findAll((item) => item.type === "button" && item.props.children === label);
  expect(buttons).toHaveLength(1);
  return buttons[0];
}
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.resetAllMocks();
  api.nodes.mockResolvedValue([]);
  api.export.mockResolvedValue({ content: "private-fixture-config", filename: "private.ovpn", password: null });
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined; client?.clear(); vi.unstubAllGlobals();
});

describe("C07-F04 export node/query state fidelity", () => {
  it("successful empty assignments show an empty state without a disabled-query skeleton", async () => {
    await mount();
    expect(client.getQueryState(userExportNodesKey(1))?.status).toBe("success");
    expect(visible()).toContain("users.exportModal.noNodes");
    expect(skeletons()).toHaveLength(0);
    expect(api.export).not.toHaveBeenCalled();
  });
  it("a failed uncached node read is visible and node retry recovers the actual export", async () => {
    api.nodes.mockRejectedValueOnce(new Error("private node read failed"));
    await mount();
    expect(client.getQueryState(userExportNodesKey(1))?.status).toBe("error");
    expect(visible()).toContain("private node read failed");
    expect(visible()).not.toContain("users.exportModal.noNodes");
    expect(skeletons()).toHaveLength(0);
    expect(api.export).not.toHaveBeenCalled();
    api.nodes.mockResolvedValueOnce([node]);
    await act(async () => { button("common.retry").props.onClick(); }); await flush();
    expect(api.nodes.mock.calls.length).toBeGreaterThanOrEqual(2);
    expect(api.resync).not.toHaveBeenCalled();
    expect(api.export).toHaveBeenCalledWith(1, 7);
    expect(skeletons()).toHaveLength(0);
  });
  it("keeps the loading skeleton while a real node request is pending, then exports", async () => {
    let release!: (nodes: Node[]) => void;
    api.nodes.mockImplementation(() => new Promise<Node[]>((resolve) => { release = resolve; }));
    await mount();
    expect(skeletons().length).toBeGreaterThan(0);
    expect(api.export).not.toHaveBeenCalled();
    await act(async () => { release([node]); }); await flush();
    expect(api.export).toHaveBeenCalledWith(1, 7);
    expect(skeletons()).toHaveLength(0);
  });
  it("keeps ordinary successful export data and download behavior", async () => {
    api.nodes.mockResolvedValue([node]); await mount();
    const download = view!.root.findAll((item) => item.type === "button" && Array.isArray(item.props.children)
      && item.props.children.includes("users.exportModal.downloadFile"));
    expect(download).toHaveLength(1);
    await act(async () => { download[0].props.onClick(); });
    expect(downloads.downloadText).toHaveBeenCalledWith("private.ovpn", "private-fixture-config");
    expect(skeletons()).toHaveLength(0);
  });
  it("keeps genuine export errors visible when an assigned node exists", async () => {
    api.nodes.mockResolvedValue([node]); api.export.mockRejectedValue(new ApiError("private export denied", 404));
    await mount();
    expect(visible()).toContain("private export denied"); expect(skeletons()).toHaveLength(0);
    expect(button("common.retry")).toBeDefined();
  });
  it("does not request export for a user with no enabled protocols", async () => {
    api.nodes.mockResolvedValue([node]); await mount({ openvpn_enabled: false });
    expect(visible()).toContain("users.exportNoProtocols"); expect(api.export).not.toHaveBeenCalled();
  });
});
