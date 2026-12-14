import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SubscriptionPortalRead, WireGuardConfigExport } from "@/types/api";

const api = vi.hoisted(() => ({ portal: vi.fn(), exportWireGuard: vi.fn() }));
vi.mock("@/lib/api/endpoints", () => ({ subscriptionPublicApi: api }));
vi.mock("next-themes", () => ({ useTheme: () => ({ resolvedTheme: "dark" }) }));
vi.mock("@/lib/panel-typography", () => ({ panelLatinFont: { variable: "fixture-font" } }));
vi.mock("@/components/providers/i18n-provider", async () => {
  const { t } = await import("@/lib/i18n");
  return { useI18n: () => ({ t: (key: string, vars?: Record<string, string | number>) => t("en", key, vars), locale: "en" }) };
});
vi.mock("@/components/subscription/subscription-theme-apply", () => ({
  paintSubscriptionTheme: vi.fn(), clearSubscriptionTheme: vi.fn(),
  captureFavicons: () => () => {}, applyBrandFavicon: vi.fn(), subLogoUrl: () => "",
}));
vi.mock("@/components/subscription/subscription-locale-toggle", () => ({ SubscriptionLocaleToggle: () => null }));
vi.mock("@/components/subscription/subscription-theme-toggle", () => ({ SubscriptionThemeToggle: () => null }));
vi.mock("@/components/enterprise/copy-button", () => ({ CopyButton: "copy" }));
vi.mock("@/components/enterprise/status-dot", () => ({ StatusDot: "dot" }));
vi.mock("@/components/enterprise/usage-bar", () => ({ UsageBar: "usage" }));
vi.mock("@/components/users/protocol-badge", () => ({ ProtocolBadge: "badge", protocolCardClass: () => "" }));
vi.mock("@/components/users/wireguard-qr", () => ({ WireGuardQr: "output" }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section" }));
vi.mock("@/components/ui/badge", () => ({ Badge: "span" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DropdownSelect: "select" }));
vi.mock("@/components/ui/tooltip", () => ({ Tooltip: "div", TooltipContent: "div", TooltipTrigger: "div" }));
vi.mock("@/lib/download", () => ({ downloadQrPng: vi.fn(), downloadText: vi.fn() }));

import { SubscriptionPortalView } from "./subscription-portal-view";

const token = "synthetic-subscription-token";
const protocol = {
  protocol: "wireguard" as const, label: "WireGuard", enabled: true, filename: "fixture.conf",
  downloadable: true, online: false, active_sessions: 0, connected_since: null,
  connected_since_label: null, last_seen_at: null, last_seen_label: "never",
};
const portal = {
  username: "fixture", status: "active", status_label: "active", status_reason: "active",
  traffic_used_bytes: 0, traffic_rx_bytes: 0, traffic_tx_bytes: 0, traffic_limit_bytes: 120_000_000,
  traffic_label: "", expiry_label: "", expiry_at: null, expiry_days_left: 28,
  node_id: 1, node_name: "Panel server", nodes: [{ id: 1, name: "Panel server", server_address: "" }, { id: 2, name: "Second server", server_address: "" }],
  protocols: [protocol], downloads_allowed: true, is_online: false, active_sessions: 0, online_protocols: [],
  last_online_at: null, last_online_label: "", brand: { name: "", welcome_text: "", support_contact: "", channel_url: "", has_logo: false, logo_rev: "" },
  theme: { kind: "apadana-theme" }, apps: {},
} as unknown as SubscriptionPortalRead;

function exportFor(nodeId: number): WireGuardConfigExport {
  const second = nodeId === 2;
  return {
    username: "fixture", node_id: nodeId,
    filename: second ? "fixture.conf" : "fixture.conf",
    content: second ? "node-two" : "node-one-a",
    qr_payload: second ? "qr-node-two" : "qr-one",
    profiles: second ? undefined : [
      { filename: "fixture.conf", content: "node-one-a", qr_payload: "qr-one" },
      { filename: "fixture-2.conf", content: "node-one-b", qr_payload: "qr-two" },
    ],
  };
}

let client: QueryClient;
let view: ReactTestRenderer | undefined;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("document", { title: "Fixture" });
  api.portal.mockReset();
  api.exportWireGuard.mockReset();
  api.portal.mockResolvedValue(portal);
  api.exportWireGuard.mockImplementation(async (_token: string, nodeId?: number) => exportFor(nodeId ?? 1));
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined;
  client.clear();
  vi.unstubAllGlobals();
});

async function mount() {
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client }, createElement(SubscriptionPortalView, { token })));
  });
  await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
}
async function openWireGuard() {
  await act(async () => {
    view!.root.findByProps({ "data-subscription-protocol-toggle": "wireguard" }).props.onClick();
  });
  await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
}
function profiles() {
  return view!.root.findAll((node) => node.props?.["data-wireguard-profile"]);
}

describe("subscription wireguard profiles", () => {
  it("shows every wireguard file for the selected server", async () => {
    await mount();
    await openWireGuard();
    const shown = profiles();
    expect(shown.map((node) => node.props["data-wireguard-profile"])).toEqual(["fixture.conf", "fixture-2.conf"]);
    expect(view!.root.findAllByType("output")).toHaveLength(0);
    await act(async () => { view!.root.findByProps({ "data-wireguard-file": "fixture.conf" }).props.onClick(); });
    expect(view!.root.findAllByType("output").map((node) => node.props.payload)).toEqual(["qr-one"]);
    await act(async () => { view!.root.findByProps({ "data-wireguard-file": "fixture-2.conf" }).props.onClick(); });
    expect(view!.root.findAllByType("output").map((node) => node.props.payload)).toEqual(["qr-two"]);
    expect(api.exportWireGuard).toHaveBeenCalledWith(token, 1);
  });

  it("keeps the active protocol and selected node while refreshed usage changes", async () => {
    await mount();
    await act(async () => { view!.root.findByType("select").props.onValueChange("2"); });
    await openWireGuard();
    expect(view!.root.findByType("select").props.value).toBe("2");
    api.portal.mockResolvedValue({ ...portal, traffic_used_bytes: 4096, traffic_rx_bytes: 4096 });
    await act(async () => {
      await client.refetchQueries({ queryKey: ["subscription", token], exact: true });
    });
    await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
    expect(client.getQueryData<SubscriptionPortalRead>(["subscription", token])?.traffic_used_bytes).toBe(4096);
    expect(view!.root.findByType("select").props.value).toBe("2");
    expect(profiles()[0].findByType("output").props.payload).toBe("qr-node-two");
    expect(api.portal).toHaveBeenCalledTimes(2);
  });

  it("reads the files of the newly selected server", async () => {
    await mount();
    await openWireGuard();
    await act(async () => { view!.root.findByType("select").props.onValueChange("2"); });
    await openWireGuard();
    expect(api.exportWireGuard).toHaveBeenLastCalledWith(token, 2);
    expect(profiles().map((node) => node.props["data-wireguard-profile"])).toEqual(["fixture.conf"]);
    expect(profiles()[0].findByType("output").props.payload).toBe("qr-node-two");
  });
});
