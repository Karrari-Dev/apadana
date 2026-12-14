import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Node, User } from "@/types/api";

const api = vi.hoisted(() => ({ nodes: vi.fn(), wireguard: vi.fn() }));
vi.mock("@/lib/api/endpoints", () => ({
  usersApi: { listNodes: api.nodes, exportWireGuard: api.wireguard, resyncNode: vi.fn() },
}));
vi.mock("@/lib/download", () => ({ downloadText: vi.fn(), downloadQrPng: vi.fn() }));
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => ({ allowedProtocols: null }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: (key: string) => key, locale: "en" }) }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/enterprise/copy-button", () => ({ CopyButton: "copy" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DialogSelect: "select" }));
vi.mock("@/components/ui/skeleton", () => ({ Skeleton: () => createElement("div", { "data-skeleton": true }) }));
vi.mock("@/components/ui/tabs", () => ({ Tabs: "div", TabsList: "div", TabsTrigger: "button", TabsContent: "div" }));
vi.mock("@/components/users/wireguard-qr", () => ({
  WireGuardQr: ({ payload }: { payload: string }) => createElement("output", { payload }),
}));
vi.mock("@/components/ui/dialog", () => ({
  Dialog: ({ open, children }: { open: boolean; children: ReactNode }) => open ? children : null,
  DialogContent: "dialog", DialogHeader: "header", DialogTitle: "h2", DialogDescription: "p",
}));
import { UnifiedExportModal } from "./unified-export-modal";

const user: User = {
  id: 1, username: "fixture", note: null, tags: [],
  openvpn_enabled: false, wireguard_enabled: true, anyconnect_enabled: false, l2tp_ipsec_enabled: false,
  data_limit_bytes: null, data_limit_mb: null, speed_limit_kbps: 1000, max_connections: 3,
  connection_limit_mode: "strict", start_date: null, expiry_date: null, disabled_until: null,
  grace_until: null, is_active: true, created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
  usage_rx_bytes: 0, usage_tx_bytes: 0, usage_bytes: 0, expiry_on_first_connect: false, expiry_duration_days: null,
};
const node: Node = {
  id: 7, name: "panel", region: "fixture", public_endpoint: "192.0.2.1", agent_endpoint: "http://192.0.2.1:8090",
  status: "online", hmac_key_id: "fixture", last_heartbeat_at: null,
  created_at: "2025-01-01T00:00:00Z", updated_at: "2025-01-01T00:00:00Z",
};
let view: ReactTestRenderer | undefined;

function qrPayloads() {
  return view!.root.findAllByType("output").map((item) => item.props.payload as string);
}
function toggles() {
  return view!.root.findAll((item) => item.props?.["data-wireguard-export-toggle"]);
}
async function flush() {
  for (let turn = 0; turn < 4; turn++) await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
}
async function mount(override: Partial<User> = {}) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client },
      createElement(UnifiedExportModal, { user: { ...user, ...override }, open: true, onOpenChange: vi.fn() })));
  });
  await flush();
}

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  api.nodes.mockReset();
  api.wireguard.mockReset();
  api.nodes.mockResolvedValue([node]);
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined;
  vi.unstubAllGlobals();
});

describe("wireguard export files", () => {
  it("keeps one file as the large code", async () => {
    api.wireguard.mockResolvedValue({
      filename: "fixture.conf", content: "one", qr_payload: "qr-one",
    });
    await mount({ max_connections: 1 });
    expect(toggles()).toHaveLength(0);
    expect(qrPayloads()).toEqual(["qr-one"]);
  });

  it("opens one wireguard file at a time and keeps the ready hint", async () => {
    api.wireguard.mockResolvedValue({
      filename: "fixture.conf", content: "one", qr_payload: "qr-one",
      profiles: [
        { filename: "fixture.conf", content: "one", qr_payload: "qr-one" },
        { filename: "fixture-2.conf", content: "two", qr_payload: "qr-two" },
      ],
    });
    await mount();
    expect(toggles().map((item) => item.props["data-wireguard-export-toggle"])).toEqual(["fixture.conf", "fixture-2.conf"]);
    expect(qrPayloads()).toEqual([]);
    expect(JSON.stringify(view!.toJSON())).toContain("users.exportModal.wireguardReady");
    await act(async () => { toggles()[0].props.onClick(); });
    expect(qrPayloads()).toEqual(["qr-one"]);
    await act(async () => { toggles()[1].props.onClick(); });
    expect(qrPayloads()).toEqual(["qr-two"]);
  });
});
