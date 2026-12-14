import { describe, expect, it } from "vitest";
import {
  nodeAttention,
  nodeDeadLetterCount,
  nodeDotVariant,
  nodeIsCommandable,
  nodesNeedingAttention,
  resolveNodesHealthAlertLevel,
} from "@/lib/node-health-alert";
import { highestNavAlert, navAlertFor, NO_NAV_ALERTS } from "@/lib/nav-alerts";
import type { Node } from "@/types/api";

function node(overrides: Partial<Node> = {}): Node {
  return {
    id: 1,
    name: "edge-1",
    region: "eu",
    public_endpoint: "1.2.3.4",
    agent_endpoint: "https://1.2.3.4:8090",
    status: "active",
    hmac_key_id: "k1",
    last_heartbeat_at: "2026-08-23T00:00:00Z",
    created_at: "2026-08-01T00:00:00Z",
    updated_at: "2026-08-23T00:00:00Z",
    ...overrides,
  };
}

describe("nodeAttention", () => {
  it("stays quiet for a healthy node", () => {
    expect(nodeAttention(node())).toBeNull();
  });

  it("flags an offline node as critical", () => {
    expect(nodeAttention(node({ status: "offline" }))?.code).toBe("offline");
    expect(nodeAttention(node({ status: "failed" }))?.severity).toBe("critical");
  });

  it("flags an active node the panel cannot command", () => {
    const target = node({ metrics: { control_plane_allowed: false } });
    expect(nodeAttention(target)).toEqual({ severity: "critical", code: "unreachable" });
  });

  it("blames the panel, not the node, on a panel-wide egress fault", () => {
    const target = node({
      metrics: { control_plane_allowed: false, control_plane_global_fault: true },
    });
    expect(nodeAttention(target)).toBeNull();
  });

  it("flags a node whose agent gave up syncing users", () => {
    const target = node({ metrics: { details: { dead_letters: { count: 3 } } } });
    expect(nodeDeadLetterCount(target)).toBe(3);
    expect(nodeAttention(target)).toEqual({ severity: "warn", code: "sync_stopped" });
  });

  it("ignores a zero dead-letter report", () => {
    const target = node({ metrics: { details: { dead_letters: { count: 0 } } } });
    expect(nodeAttention(target)).toBeNull();
  });

});

describe("resolveNodesHealthAlertLevel", () => {
  const allowed = { role: "admin", canReadNodes: true, forbidden: false };

  it("is silent with no nodes or all healthy", () => {
    expect(resolveNodesHealthAlertLevel({ ...allowed, nodes: [] })).toBe("none");
    expect(resolveNodesHealthAlertLevel({ ...allowed, nodes: [node()] })).toBe("none");
  });

  it("escalates to critical when any node is critical", () => {
    const nodes = [node({ metrics: { details: { dead_letters: { count: 1 } } } }), node({ id: 2, status: "offline" })];
    expect(resolveNodesHealthAlertLevel({ ...allowed, nodes })).toBe("critical");
  });

  it("warns when only warn-level nodes exist", () => {
    const nodes = [node({ status: "degraded" })];
    expect(resolveNodesHealthAlertLevel({ ...allowed, nodes })).toBe("warn");
  });

  it("never alerts resellers or admins without nodes.read", () => {
    const nodes = [node({ status: "offline" })];
    expect(resolveNodesHealthAlertLevel({ ...allowed, role: "reseller", nodes })).toBe("none");
    expect(resolveNodesHealthAlertLevel({ ...allowed, canReadNodes: false, nodes })).toBe("none");
    expect(resolveNodesHealthAlertLevel({ ...allowed, forbidden: true, nodes })).toBe("none");
  });

  it("uses warning not success for an active node the panel cannot command", () => {
    const target = node({ metrics: { control_plane_allowed: false } });
    expect(nodeDotVariant(target)).toBe("warning");
    expect(nodeIsCommandable(target)).toBe(false);
    expect(nodeDotVariant(node())).toBe("success");
    expect(nodeIsCommandable(node())).toBe(true);
    expect(nodeDotVariant(node({ status: "offline" }))).toBe("danger");
  });

  it("lists every node needing attention", () => {
    const nodes = [node(), node({ id: 2, status: "offline" }), node({ id: 3, status: "degraded" })];
    expect(nodesNeedingAttention(nodes).map((entry) => entry.node.id)).toEqual([2, 3]);
  });
});

describe("navAlertFor", () => {
  it("puts the node dot on nodes", () => {
    const alerts = { nodes: "critical" } as const;
    expect(navAlertFor(alerts, "/dashboard")).toBeNull();
    expect(navAlertFor(alerts, "/nodes")).toEqual({
      level: "critical",
      labelKey: "nav.nodesHealthAlert",
    });
    expect(navAlertFor(alerts, "/users")).toBeNull();
  });

  it("hides the dot when a source is quiet", () => {
    expect(navAlertFor(NO_NAV_ALERTS, "/nodes")).toBeNull();
    expect(navAlertFor({ nodes: "warn" }, "/dashboard")).toBeNull();
  });

  it("collapses to the worst level for the mobile menu button", () => {
    expect(highestNavAlert(NO_NAV_ALERTS)).toBe("none");
    expect(highestNavAlert({ nodes: "warn" })).toBe("warn");
    expect(highestNavAlert({ nodes: "critical" })).toBe("critical");
  });
});
