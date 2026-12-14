import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SubscriptionPortalRead } from "@/types/api";

const api = vi.hoisted(() => ({ portal: vi.fn() }));
const ui = vi.hoisted(() => ({ locale: "en" as "en" | "fa" }));
vi.mock("@/lib/api/endpoints", () => ({ subscriptionPublicApi: api }));
vi.mock("next-themes", () => ({ useTheme: () => ({ resolvedTheme: "dark" }) }));
vi.mock("@/lib/panel-typography", () => ({ panelLatinFont: { variable: "fixture-font" } }));
vi.mock("@/components/providers/i18n-provider", async () => {
  const { t } = await import("@/lib/i18n");
  return { useI18n: () => ({ t: (key: string, vars?: Record<string, string | number>) => t(ui.locale, key, vars), locale: ui.locale }) };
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

import { SubscriptionPortalView } from "./subscription-portal-view";
import { ApiError } from "@/lib/api/client";
import { t } from "@/lib/i18n";

const token = "synthetic-subscription-token";
const queryKey = ["subscription", token];
const portal = {
  username: "LAST_SUCCESS_FIXTURE", status: "active", status_label: "active",
  traffic_used_bytes: 64, traffic_rx_bytes: 32, traffic_tx_bytes: 32, traffic_limit_bytes: null,
  traffic_label: "", expiry_label: "", expiry_at: null, expiry_days_left: null,
  node_id: 1, node_name: "Fixture node", nodes: [{ id: 1, name: "Fixture node" }],
  protocols: [], downloads_allowed: true, is_online: true, active_sessions: 0, online_protocols: [],
  last_online_at: null, last_online_label: "", brand: { name: "", has_logo: false },
  theme: {}, apps: {},
} as unknown as SubscriptionPortalRead;

let client: QueryClient;
let view: ReactTestRenderer | undefined;

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("document", { title: "Fixture" });
  api.portal.mockReset();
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
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
  await act(async () => { await new Promise((resolve) => setTimeout(resolve, 0)); });
}
async function firstSuccess() {
  api.portal.mockResolvedValue(portal);
  await client.fetchQuery({ queryKey, queryFn: () => api.portal(token) });
  await mount();
  expect(visible()).toContain(portal.username);
}
async function refreshFailure(error: Error) {
  api.portal.mockRejectedValue(error);
  await act(async () => {
    await client.refetchQueries({ queryKey });
    await new Promise((resolve) => setTimeout(resolve, 0));
  });
  expect(client.getQueryState(queryKey)?.error).toBe(error);
  expect(client.getQueryData(queryKey)).toEqual(portal);
}
const visible = () => JSON.stringify(view!.toJSON());
const staleWarnings = () => view!.root.findAll((node) => node.type === "section" && node.props.role === "status");
const failures = [
  ["429", () => new ApiError("synthetic rate-limit response", 429)],
  ["503", () => new ApiError("synthetic unavailable response", 503)],
  ["transport", () => new Error("synthetic transport failure")],
] as const;

describe.each(["en", "fa"] as const)("%s subscription error feedback", (locale) => {
  beforeEach(() => { ui.locale = locale; });

  it.each(failures)("marks retained data stale after a %s refresh failure", async (_label, makeError) => {
    await firstSuccess();
    await refreshFailure(makeError());
    expect(visible()).toContain(portal.username);
    expect(staleWarnings()).toHaveLength(1);
    expect(visible()).toContain(t(locale, "subscription.refreshError"));
    expect(visible()).not.toContain(t(locale, "subscription.notFound"));
  });

  it.each(failures)("does not mislabel an initial %s error as a missing subscription", async (_label, makeError) => {
    const error = makeError();
    api.portal.mockRejectedValue(error);
    await mount();
    expect(client.getQueryState(queryKey)?.error).toBe(error);
    expect(client.getQueryData(queryKey)).toBeUndefined();
    expect(visible()).toContain(t(locale, "subscription.loadError"));
    expect(visible()).not.toContain(t(locale, "subscription.notFound"));
    expect(visible()).not.toContain(t(locale, "subscription.errorInvalid"));
    expect(staleWarnings()).toHaveLength(0);
  });

  it.each([false, true])("preserves the invalid-link 404 branch with prior data=%s", async (cached) => {
    const error = new ApiError("synthetic missing link", 404);
    if (cached) {
      await firstSuccess();
      await refreshFailure(error);
    } else {
      api.portal.mockRejectedValue(error);
      await mount();
    }
    expect(visible()).toContain(t(locale, "subscription.errorInvalid"));
    expect(visible()).not.toContain(portal.username);
    expect(staleWarnings()).toHaveLength(0);
  });

  it("keeps successful data clear of an error/stale warning", async () => {
    await firstSuccess();
    expect(staleWarnings()).toHaveLength(0);
    expect(visible()).not.toContain(t(locale, "subscription.loadError"));
  });

  it("clears the stale warning when a later real query succeeds", async () => {
    await firstSuccess();
    await refreshFailure(new ApiError("synthetic unavailable response", 503));
    expect(staleWarnings()).toHaveLength(1);
    const recovered = { ...portal, username: "NEW_SUCCESS_FIXTURE" };
    api.portal.mockResolvedValue(recovered);
    await act(async () => {
      await client.refetchQueries({ queryKey });
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
    expect(staleWarnings()).toHaveLength(0);
    expect(visible()).toContain(recovered.username);
    expect(visible()).not.toContain(portal.username);
  });
});
