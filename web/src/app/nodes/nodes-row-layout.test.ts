import { readFileSync } from "node:fs";
import { createElement, type ReactNode } from "react";
import { act, create, type ReactTestInstance, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Node } from "@/types/api";
const io = vi.hoisted(() => ({ list: vi.fn(), stats: vi.fn() }));
const actor = vi.hoisted(() => ({ id: 1, role: "admin", permissions: ["admin.full"], locale: "en" as "en" | "fa" }));
vi.mock("next/dynamic", () => ({ default: () => () => null }));
vi.mock("@/lib/api/endpoints", () => ({ nodesApi: { list: io.list }, sessionsApi: { statsByNode: io.stats } }));
vi.mock("@/lib/api/client", () => ({ ApiError: class ApiError extends Error {} }));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => actor }));
vi.mock("@/components/providers/i18n-provider", async () => {
  const { t } = await import("@/lib/i18n");
  const translate = (key: string, vars?: Record<string, string | number>) => t(actor.locale, key, vars);
  return { useI18n: () => ({ locale: actor.locale, t: translate }) };
});
vi.mock("@/components/nodes/node-job-provider", () => ({ useNodeJobs: () => ({ jobs: [], openLog: vi.fn() }) }));
vi.mock("@/components/nodes/node-protocol-status-row", () => ({ NodeProtocolStatusCell: () => createElement("span", null, "protocols"), NodeProtocolStatusRow: () => null }));
vi.mock("@/components/nodes/node-protocol-ports", () => ({ NodeProtocolPortsCell: () => createElement("span", null, "ports"), NodeProtocolPortsBlock: () => null }));
vi.mock("@/hooks/use-realtime", () => ({ useRealtime: () => ({ status: "online" }) }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn(), message: vi.fn() } }));
vi.mock("@/components/enterprise/realtime-indicator", () => ({ RealtimeIndicator: () => null }));
vi.mock("@/components/enterprise/status-dot", () => ({ StatusDot: () => createElement("i") }));
vi.mock("@/components/layout/shell-heading", () => ({ ShellHeading: ({ children }: { children: ReactNode }) => children }));
vi.mock("@/components/enterprise/table-skeleton", () => ({ CardGridSkeleton: () => null }));
vi.mock("@/components/enterprise/empty-state", () => ({ EmptyState: () => null }));
vi.mock("@/components/enterprise/error-state", () => ({ ErrorState: () => null }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/badge", () => ({ Badge: "span" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div", CardHeader: "header", CardTitle: "h3" }));
import NodesPageContent from "@/app/nodes/nodes-page-content";
import { t } from "@/lib/i18n";

const now = "2030-01-01T01:00:00Z";
const node = (id: number, name: string, extra: Partial<Node> = {}): Node => ({ id, name, display_name: name, region: "Frankfurt", public_endpoint: "192.0.2.1", agent_endpoint: "192.0.2.1:9443", status: "active", hmac_key_id: "k", last_heartbeat_at: now, agent_version: "1.0.0", metrics: { cpu_percent: 12, memory_percent: 41 }, created_at: now, updated_at: now, ...extra });
let client: QueryClient;
let view: ReactTestRenderer | undefined;
function text(n: ReactTestInstance | string): string { return typeof n === "string" ? n : n.children.map(text).join(""); }
async function settle() { for (let step = 0; step < 3; step++) await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)); }); }
async function mount() {
  await act(async () => { view = create(createElement(QueryClientProvider, { client }, createElement(NodesPageContent))); });
  await settle();
}
const rows = () => view!.root.findAll(n => n.type === "tr" && n.props["data-node-row"] !== undefined);
beforeEach(() => {
  vi.resetAllMocks(); actor.permissions = ["admin.full"]; actor.locale = "en";
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  const storage = { getItem: (key: string) => (key === "apadana:nodes-view" ? "table" : null), setItem: vi.fn(), removeItem: vi.fn() };
  vi.stubGlobal("localStorage", storage);
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
  io.list.mockResolvedValue([node(6, "node6"), node(7, "node7", { status: "offline", region: "Paris" })]);
  io.stats.mockResolvedValue([{ node_id: 6, session_count: 3, bytes_up: 1, bytes_down: 2, bytes_total: 3 }]);
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); }); view = undefined;
  await client.cancelQueries(); client.clear(); vi.unstubAllGlobals();
});

describe("nodes row layout", () => {
  it.each(["en", "fa"] as const)("renders one clean row per node with grouped identity and labelled cells in %s", async locale => {
    actor.locale = locale; await mount();
    const heads = view!.root.findAllByType("th").map(text);
    expect(heads).toEqual(["nodes.columns.name", "nodes.columns.cpu", "nodes.columns.ram", "nodes.columns.protocols", "nodes.columns.ports", "nodes.columns.sessions", "nodes.columns.agent", "common.actions"].map(key => t(locale, key)));
    expect(rows()).toHaveLength(2);
    for (const row of rows()) expect(row.findAllByType("td")).toHaveLength(8);
    const [first, second] = rows();
    const identity = first.findAllByType("td")[0];
    expect(text(identity)).toContain("node6");
    expect(text(identity)).toContain(t(locale, "common.online"));
    expect(text(identity)).toContain("Frankfurt");
    expect(text(second.findAllByType("td")[0])).toContain("Paris");
    expect(text(first.findAllByType("td")[5])).toContain("3");
    expect(text(first.findAllByType("td")[6])).toContain(t(locale, "nodes.columns.heartbeat"));
    for (const cell of first.findAllByType("td").slice(1, 7)) expect(cell.findAll(n => n.type === "span" && typeof n.props.className === "string" && n.props.className.includes("label"))).toHaveLength(1);
    expect(first.findAllByType("td")[7].findAllByType("button").length).toBeGreaterThanOrEqual(4);
  });
  it("hides the actions column for a read-only admin", async () => {
    actor.permissions = ["nodes.read"]; await mount();
    expect(view!.root.findAllByType("th")).toHaveLength(7);
    for (const row of rows()) expect(row.findAllByType("td")).toHaveLength(7);
  });
  it("keeps every node on one line and scrolls sideways instead of stacking into cards", () => {
    const css = readFileSync(new URL("./nodes.module.css", import.meta.url), "utf8");
    expect(css).toMatch(/\.tableRegion \{[^}]*overflow-x: auto/);
    expect(css).toMatch(/\.table \{[^}]*min-inline-size: max-content;[^}]*table-layout: auto/);
    expect(css).toMatch(/\.row > td \{[^}]*white-space: nowrap/);
    expect(css).toMatch(/\.actionGroup \{[^}]*flex-wrap: nowrap/);
    expect(css).toMatch(/\.label \{ display: none; \}/);
    expect(css).not.toMatch(/table-layout: fixed/);
    expect(css).not.toMatch(/@container nodes \(max-width: 860px\)/);
    expect(css).not.toMatch(/\.label \{ display: block/);
    expect(css).not.toMatch(/grid-template-areas/);
  });
  it("pins the actions column to the edge on wide screens only", () => {
    const css = readFileSync(new URL("./nodes.module.css", import.meta.url), "utf8");
    expect(css).toMatch(/@media \(min-width: 601px\) \{\s*\.row > td:last-child \{[^}]*position: sticky;[^}]*inset-inline-end: 0;[^}]*background: var\(--apd-neo-surface\)/);
  });
});
