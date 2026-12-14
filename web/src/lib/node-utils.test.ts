import { describe, expect, it } from "vitest";
import { nodesAllowedForReseller } from "@/lib/node-utils";
import type { Node } from "@/types/api";

function node(id: number): Node {
  return { id } as Node;
}

describe("nodesAllowedForReseller", () => {
  const nodes = [node(1), node(2), node(3)];

  it("returns every node when the shop has no allow-list", () => {
    expect(nodesAllowedForReseller(nodes, [])).toEqual(nodes);
    expect(nodesAllowedForReseller(nodes, undefined)).toEqual(nodes);
    expect(nodesAllowedForReseller(nodes, null)).toEqual(nodes);
  });

  it("keeps only nodes the shop is allowed to use", () => {
    expect(nodesAllowedForReseller(nodes, [3, 1]).map((item) => item.id)).toEqual([1, 3]);
  });
});
