import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SubscriptionPortalRead } from "@/types/api";

const api = vi.hoisted(() => ({
  portal: vi.fn(), exportWireGuard: vi.fn(), exportOpenVpn: vi.fn(),
  exportAnyConnect: vi.fn(), exportL2tp: vi.fn(),
}));
const toast = vi.hoisted(() => ({ error: vi.fn(), success: vi.fn() }));
const downloads = vi.hoisted(() => ({ downloadText: vi.fn(), downloadQrPng: vi.fn() }));
const translate = vi.hoisted(() => (key: string, vars?: unknown) => key + JSON.stringify(vars ?? ""));
vi.mock("@/lib/api/endpoints", () => ({ subscriptionPublicApi: api }));
vi.mock("sonner", () => ({ toast }));
vi.mock("@/lib/download", () => downloads);
vi.mock("next-themes", () => ({ useTheme: () => ({ resolvedTheme: "dark" }) }));
vi.mock("@/lib/panel-typography", () => ({ panelLatinFont: { variable: "fixture-font" } }));
vi.mock("@/components/providers/i18n-provider", () => ({
  useI18n: () => ({ t: translate, locale: "en" }),
}));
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

import { SubscriptionPortalView } from "./subscription-portal-view";

type Protocol = "wireguard" | "openvpn" | "anyconnect" | "l2tp";
type Pending = {
  node: number; resolve: (value: unknown) => void; reject: (reason: Error) => void;
};
let view: ReactTestRenderer | undefined;
let client: QueryClient;
let pending: Pending[];

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("document", { title: "Fixture" });
  vi.clearAllMocks();
  pending = [];
  for (const method of [api.exportWireGuard, api.exportOpenVpn, api.exportAnyConnect, api.exportL2tp]) {
    method.mockImplementation((_token: string, node: number) =>
      new Promise((resolve, reject) => pending.push({ node, resolve, reject })));
  }
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined;
  client.clear();
  vi.unstubAllGlobals();
});

async function mount(protocol: Protocol, policy: Partial<SubscriptionPortalRead> = {}) {
  const portal = {
    username: "fixture", status: "active", status_label: "active",
    traffic_used_bytes: 0, traffic_rx_bytes: 0, traffic_tx_bytes: 0, traffic_limit_bytes: null,
    traffic_label: "", expiry_label: "", expiry_at: null, expiry_days_left: null,
    node_id: 1, node_name: "A", nodes: [{ id: 1, name: "A" }, { id: 2, name: "B" }],
    protocols: [{ protocol, enabled: true, downloadable: ["wireguard", "openvpn"].includes(protocol),
      online: false, active_sessions: 0, connected_since: null, last_online_at: null }],
    downloads_allowed: true, is_online: false, active_sessions: 0, online_protocols: [],
    last_online_at: null, last_online_label: "", brand: { name: "", has_logo: false },
    theme: {}, apps: {}, ...policy,
  } as unknown as SubscriptionPortalRead;
  api.portal.mockResolvedValue(portal);
  client.setQueryData(["subscription", "fixture-token"], portal);
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client },
      createElement(SubscriptionPortalView, { token: "fixture-token" })));
  });
}
const card = () => view!.root.find((n) => typeof n.type === "function" && n.type.name === "ProtocolCard");
const visible = () => JSON.stringify(view!.toJSON());
async function open() {
  await act(async () => { card().findAllByType("button")[0].props.onClick(); });
}
async function select(node: number) {
  await act(async () => { view!.root.findByType("select").props.onValueChange(String(node)); });
}
function result(node: number, label: string) {
  return { node_id: node, filename: label, content: label, qr_payload: label,
    username: label, password: label, server: label, ipsec_psk: label };
}
async function resolve(index: number, label: string) {
  await act(async () => { pending[index].resolve(result(pending[index].node, label)); });
}

describe("one current protocol accordion", () => {
  it("does not activate or fetch an export from a disabled but still online protocol badge", async () => {
    vi.stubGlobal("requestAnimationFrame", (callback: () => void) => { callback(); return 1; });
    await mount("openvpn", {
      is_online: true, online_protocols: ["openvpn"],
      protocols: [{ protocol: "openvpn", enabled: false, downloadable: false,
        online: true, active_sessions: 1, connected_since: null, last_seen_at: null,
      }] as unknown as SubscriptionPortalRead["protocols"],
    });
    const badge = view!.root.findByProps({ "data-subscription-connected-protocol": "openvpn" });
    await act(async () => { badge.props.onClick(); });
    expect(card().props.open).toBe(false);
    expect(pending).toHaveLength(0);
    expect(api.exportOpenVpn).not.toHaveBeenCalled();
    expect(visible()).not.toContain("CURRENT_EXPORT");
  });

  async function mountPair() {
    await mount("openvpn", {
      protocols: ["openvpn", "wireguard"].map(protocol => ({
        protocol, enabled: true, downloadable: true, online: false,
        active_sessions: 0, connected_since: null, last_online_at: null,
      })) as unknown as SubscriptionPortalRead["protocols"],
    });
  }
  const toggle = (protocol: Protocol) => view!.root.findByProps({ "data-subscription-protocol-toggle": protocol });
  async function click(protocol: Protocol) {
    await act(async () => { toggle(protocol).props.onClick(); });
  }
  const expanded = () => view!.root.findAll(node =>
    node.type === "button" && node.props["data-subscription-protocol-toggle"] && node.props["aria-expanded"])
    .map(node => node.props["data-subscription-protocol-toggle"]);

  it("opens only one protocol, closes it, and explicitly refreshes on reopening", async () => {
    await mountPair();
    await click("openvpn");
    await resolve(0, "OVPN_CURRENT");
    expect(expanded()).toEqual(["openvpn"]);
    await click("wireguard");
    expect(expanded()).toEqual(["wireguard"]);
    expect(visible()).not.toContain("OVPN_CURRENT");
    await resolve(1, "WG_CURRENT");
    await click("wireguard");
    expect(expanded()).toEqual([]);
    await click("openvpn");
    expect(pending).toHaveLength(3);
    expect(visible()).not.toContain("OVPN_CURRENT");
    await resolve(2, "OVPN_FRESH");
    expect(visible()).toContain("OVPN_FRESH");
  });

  it("a late error from the prior protocol cannot close the newer open protocol", async () => {
    await mountPair();
    await click("openvpn");
    await click("wireguard");
    await resolve(1, "WG_CURRENT");
    await act(async () => { pending[0].reject(new Error("prior protocol failure")); });
    expect(expanded()).toEqual(["wireguard"]);
    expect(visible()).toContain("WG_CURRENT");
    expect(visible()).not.toContain("prior protocol failure");
  });

  it("a node switch closes the active protocol and retires its pending response", async () => {
    await mountPair();
    await click("openvpn");
    await select(2);
    expect(expanded()).toEqual([]);
    await click("wireguard");
    expect(pending.map(p => p.node)).toEqual([1, 2]);
    await resolve(1, "NEW_NODE_WG");
    await resolve(0, "RETIRED_NODE_OVPN");
    expect(expanded()).toEqual(["wireguard"]);
    expect(visible()).toContain("NEW_NODE_WG");
    expect(visible()).not.toContain("RETIRED_NODE_OVPN");
  });

  it("query refreshes do not refetch an already open export", async () => {
    await mountPair();
    await click("openvpn");
    await resolve(0, "CURRENT_EXPORT");
    const queryKey = ["subscription", "fixture-token"];
    const old = client.getQueryData<SubscriptionPortalRead>(queryKey)!;
    await act(async () => {
      client.setQueryData(queryKey, { ...old, traffic_used_bytes: 1024 });
      await new Promise(resolve => setTimeout(resolve, 0));
    });
    expect(expanded()).toEqual(["openvpn"]);
    expect(pending).toHaveLength(1);
    expect(visible()).toContain("CURRENT_EXPORT");
  });
});

describe.each<Protocol>(["wireguard", "openvpn", "anyconnect", "l2tp"])("%s node export ownership", (protocol) => {
  it("ignores late old-node cache and downloads only the newly selected config", async () => {
    await mount(protocol);
    await open();
    await select(2);
    await resolve(0, "OLD_NODE_A");
    await open();
    expect(pending.map((p) => p.node)).toEqual([1, 2]);
    await resolve(1, "CURRENT_NODE_B");
    expect(visible()).toContain("CURRENT_NODE_B");
    expect(visible()).not.toContain("OLD_NODE_A");
    if (protocol === "wireguard" || protocol === "openvpn") {
      const button = card().findAllByType("button").find((n) =>
        n.findAllByType("span").some((span) => span.children.some((child) =>
          typeof child === "string" && child.includes("subscription.downloadNamed"))));
      expect(button).toBeDefined();
      api.exportWireGuard.mockResolvedValue(result(2, "CURRENT_NODE_B"));
      api.exportOpenVpn.mockResolvedValue(result(2, "CURRENT_NODE_B"));
      await act(async () => { button!.props.onClick(); });
      expect(downloads.downloadText).toHaveBeenCalledWith(
        protocol === "wireguard" ? "CURRENT_NODE_B.conf" : "CURRENT_NODE_B.ovpn",
        "CURRENT_NODE_B",
      );
    }
  });
  it("starts the new request while the old request remains pending", async () => {
    await mount(protocol);
    await open();
    await select(2);
    await open();
    expect(pending.map((p) => p.node)).toEqual([1, 2]);
    await resolve(1, "CURRENT_NODE_B");
    await resolve(0, "OLD_NODE_A");
    expect(visible()).toContain("CURRENT_NODE_B");
    expect(visible()).not.toContain("OLD_NODE_A");
  });
  it("ignores old errors without closing the current card", async () => {
    await mount(protocol);
    await open();
    await select(2);
    await open();
    expect(pending.map((p) => p.node)).toEqual([1, 2]);
    await resolve(1, "CURRENT_NODE_B");
    await act(async () => { pending[0].reject(new Error("old failure")); });
    expect(toast.error).not.toHaveBeenCalled();
    expect(visible()).toContain("CURRENT_NODE_B");
  });
  it("separates repeated A to B to A selection generations", async () => {
    await mount(protocol);
    await open();
    await select(2);
    await open();
    await select(1);
    await open();
    expect(pending.map((p) => p.node)).toEqual([1, 2, 1]);
    await resolve(2, "CURRENT_A_GENERATION");
    await resolve(0, "OLD_A_GENERATION");
    await resolve(1, "OLD_B_GENERATION");
    expect(visible()).toContain("CURRENT_A_GENERATION");
    expect(visible()).not.toContain("OLD_A_GENERATION");
    expect(visible()).not.toContain("OLD_B_GENERATION");
  });
  it("keeps current-request errors visible and allows retry", async () => {
    await mount(protocol);
    await open();
    await act(async () => { pending[0].reject(new Error("current failure")); });
    expect(toast.error).toHaveBeenCalledTimes(1);
    await open();
    expect(pending.map((p) => p.node)).toEqual([1, 1]);
    await resolve(1, "CURRENT_RETRY");
    expect(visible()).toContain("CURRENT_RETRY");
  });
});

describe.each<Protocol>(["wireguard", "openvpn", "anyconnect", "l2tp"])("%s fresh details", (protocol) => {
  it("requests current credentials on reopen after same-node backend changes", async () => {
    await mount(protocol);
    await open();
    await resolve(0, "OLD_BACKEND_GENERATION");
    await open();
    await open();
    expect(pending.map((p) => p.node)).toEqual([1, 1]);
    expect(visible()).not.toContain("OLD_BACKEND_GENERATION");
    await resolve(1, "NEW_BACKEND_GENERATION");
    expect(visible()).toContain("NEW_BACKEND_GENERATION");
  });
  it("does not fall back to old credentials when refresh fails", async () => {
    await mount(protocol);
    await open();
    await resolve(0, "OLD_BACKEND_GENERATION");
    await open();
    await open();
    expect(pending).toHaveLength(2);
    await act(async () => { pending[1].reject(new Error("refresh failed")); });
    expect(toast.error).toHaveBeenCalledTimes(1);
    expect(visible()).not.toContain("OLD_BACKEND_GENERATION");
  });
});

function downloadButton() {
  return card().findAllByType("button").find((n) =>
    n.findAllByType("span").some((span) => span.children.some((child) =>
      typeof child === "string" && child.includes("subscription.downloadNamed"))))!;
}
function qrButton() {
  return card().findAllByType("button").find((n) => n.findAllByType("output").length > 0)!;
}
describe.each(["wireguard", "openvpn", "qr"] as const)("%s fresh download", (kind) => {
  const protocol = kind === "qr" ? "wireguard" : kind;
  async function loaded() {
    await mount(protocol);
    await open();
    await resolve(0, "OLD_BACKEND_GENERATION");
    await act(async () => { (kind === "qr" ? qrButton() : downloadButton()).props.onClick(); });
  }
  it("fetches the current backend export before saving", async () => {
    await loaded();
    expect(pending.map((p) => p.node)).toEqual([1, 1]);
    expect(downloads.downloadText).not.toHaveBeenCalled();
    expect(downloads.downloadQrPng).not.toHaveBeenCalled();
    await resolve(1, "NEW_BACKEND_GENERATION");
    if (kind === "qr") {
      expect(downloads.downloadQrPng).toHaveBeenCalledWith("NEW_BACKEND_GENERATION-qr", "NEW_BACKEND_GENERATION");
    } else {
      expect(downloads.downloadText).toHaveBeenCalledWith(
        kind === "wireguard" ? "NEW_BACKEND_GENERATION.conf" : "NEW_BACKEND_GENERATION.ovpn",
        "NEW_BACKEND_GENERATION",
      );
    }
  });
  it("never saves stale content as a fallback for a failed fresh request", async () => {
    await loaded();
    expect(pending).toHaveLength(2);
    await act(async () => { pending[1].reject(new Error("refresh failed")); });
    expect(downloads.downloadText).not.toHaveBeenCalled();
    expect(downloads.downloadQrPng).not.toHaveBeenCalled();
    expect(toast.success).not.toHaveBeenCalled();
    expect(toast.error).toHaveBeenCalledTimes(1);
  });
  it("does not save a fresh response after its selection is retired", async () => {
    await loaded();
    expect(pending).toHaveLength(2);
    await select(2);
    await resolve(1, "RETIRED_A_GENERATION");
    expect(downloads.downloadText).not.toHaveBeenCalled();
    expect(downloads.downloadQrPng).not.toHaveBeenCalled();
    expect(toast.success).not.toHaveBeenCalled();
    expect(toast.error).not.toHaveBeenCalled();
  });
});


describe("effective subscription reason", () => {
  it.each([
    ["expired", "traffic_expired"], ["expired", "time_expired"],
    ["expired", "time_and_traffic_expired"], ["active", "grace_period"],
    ["disabled", "subscription_frozen"], ["disabled", "user_disabled"],
  ] as const)("shows current policy %s/%s", async (status, status_reason) => {
    await mount("wireguard", { status, status_reason });
    expect(visible()).toContain(`subscription.policyReasons.${status_reason}`);
  });
  it("preserves the old status label when a legacy response has no reason", async () => {
    await mount("wireguard", { status: "expired" });
    expect(visible()).toContain("subscription.accountStatus.expired");
  });
});
