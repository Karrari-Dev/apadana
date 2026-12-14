import { createElement } from "react";
import { act, create, type ReactTestRenderer, type ReactTestInstance } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { TrafficRankItem } from "@/types/api";

vi.mock("next/link", () => ({ default: "a" }));
vi.mock("@/components/providers/panel-prefix-provider", () => ({ usePanelPath: () => (href: string) => `/panel${href}` }));
vi.mock("@/components/enterprise/empty-state", () => ({
  EmptyState: ({ title, description }: { title: string; description: string }) => createElement("aside", null, title, " ", description),
}));
import { TrafficRankBoard } from "./traffic-rank-board";

let view: ReactTestRenderer | undefined;
const leader: TrafficRankItem = { id: 1, label: "Leader", rx_bytes: 600, tx_bytes: 400, total_bytes: 1000 };
function item(total: number): TrafficRankItem {
  return { id: 2, label: "Follower", rx_bytes: total, tx_bytes: 0, total_bytes: total };
}
function text(node: ReactTestInstance | string): string { return typeof node === "string" ? node : node.children.map(text).join(""); }
async function mount(items: TrafficRankItem[], kind: "user" | "node", emptyTitle?: string, emptyDescription?: string) {
  await act(async () => { view = create(createElement(TrafficRankBoard, { items, kind, emptyTitle, emptyDescription })); });
}
function rowShare(index: number) {
  const rows = view!.root.findAllByType("li");
  const labels = rows[index].findAll((node) => node.type === "span" && text(node).endsWith("% of leader"));
  const bars = rows[index].findAll((node) => node.type === "div" && typeof node.props.style?.width === "string");
  expect(labels).toHaveLength(1); expect(bars).toHaveLength(1);
  return { label: text(labels[0]), width: bars[0].props.style.width };
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
});

describe("P4-T09 numeric leader share versus visual minimum", () => {
  for (const kind of ["user", "node"] as const) {
    it(`${kind}: shows the actual small share while keeping a visible minimum bar`, async () => {
      await mount([leader, item(1)], kind);
      expect(rowShare(1)).toEqual({ label: "0.1% of leader", width: "4%" });
    });
  }
  it("does not inflate a two-percent follower to the four-percent display floor", async () => {
    await mount([leader, item(20)], "user");
    expect(rowShare(1)).toEqual({ label: "2% of leader", width: "4%" });
  });
  it("keeps a zero follower numeric zero while retaining the existing visual floor", async () => {
    await mount([leader, item(0)], "node");
    expect(rowShare(1)).toEqual({ label: "0% of leader", width: "4%" });
  });
  it("retains ordinary leader/follower percentages, widths and user links", async () => {
    await mount([leader, item(500)], "user");
    expect(rowShare(0)).toEqual({ label: "100% of leader", width: "100%" });
    expect(rowShare(1)).toEqual({ label: "50% of leader", width: "50%" });
    expect(view!.root.findAllByType("a").map((node) => node.props.href)).toEqual(["/panel/users/1", "/panel/users/2"]);
  });
  it("retains zero widths and labels when the leading total is zero", async () => {
    await mount([{ ...leader, rx_bytes: 0, tx_bytes: 0, total_bytes: 0 }, item(0)], "node");
    expect(rowShare(0)).toEqual({ label: "0% of leader", width: "0%" });
    expect(rowShare(1)).toEqual({ label: "0% of leader", width: "0%" });
  });
  it("retains the empty-board content without producing rank rows", async () => {
    await mount([], "user", "Fixture empty", "Fixture description");
    expect(view!.root.findAllByType("li")).toHaveLength(0);
    expect(text(view!.root)).toContain("Fixture empty Fixture description");
  });
});
