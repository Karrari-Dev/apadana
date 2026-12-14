import type { Node } from "@/types/api";
import type { HealthAlertLevel } from "@/lib/system-health-alert";


export type NodeAttentionCode =
  | "offline"
  | "degraded"
  | "unreachable"
  | "sync_stopped";

export type NodeAttention = {
  severity: "critical" | "warn";
  code: NodeAttentionCode;
} | null;

function metricsOf(node: Node): Record<string, unknown> {
  return (node.metrics ?? {}) as Record<string, unknown>;
}

function detailsOf(node: Node): Record<string, unknown> {
  const details = metricsOf(node).details;
  return details && typeof details === "object" ? (details as Record<string, unknown>) : {};
}

export function nodeDeadLetterCount(node: Node): number {
  const dead = detailsOf(node).dead_letters;
  if (!dead || typeof dead !== "object") return 0;
  const count = (dead as { count?: unknown }).count;
  return typeof count === "number" && count > 0 ? count : 0;
}


export function nodeControlPlaneDown(node: Node): boolean {
  const metrics = metricsOf(node);
  if (metrics.control_plane_global_fault === true) return false;
  return metrics.control_plane_allowed === false;
}

export function nodeAttention(node: Node): NodeAttention {
  if (node.status === "offline" || node.status === "failed") {
    return { severity: "critical", code: "offline" };
  }
  if (nodeControlPlaneDown(node)) {
    return { severity: "critical", code: "unreachable" };
  }
  if (nodeDeadLetterCount(node) > 0) {
    return { severity: "warn", code: "sync_stopped" };
  }
  if (node.status === "degraded" || node.status === "recovering") {
    return { severity: "warn", code: "degraded" };
  }
  return null;
}


export function nodeDotVariant(node: Node): "success" | "warning" | "danger" | "muted" {
  const attention = nodeAttention(node);
  if (attention?.code === "offline") return "danger";
  if (attention) return "warning";
  if (node.status === "active") return "success";
  if (node.status === "degraded" || node.status === "recovering" || node.status === "provisioning") {
    return "warning";
  }
  if (node.status === "offline" || node.status === "failed") return "danger";
  return "muted";
}

export function nodeIsCommandable(node: Node): boolean {
  return node.status === "active" && nodeAttention(node) === null;
}

export function nodesNeedingAttention(nodes: Node[]): { node: Node; attention: NodeAttention }[] {
  return nodes
    .map((node) => ({ node, attention: nodeAttention(node) }))
    .filter((entry) => entry.attention !== null);
}

export function canPollNodesHealth(input: {
  role?: string | null;
  canReadNodes: boolean;
}): boolean {
  return Boolean(input.role && input.role !== "reseller" && input.canReadNodes);
}

export function resolveNodesHealthAlertLevel(input: {
  role?: string | null;
  canReadNodes: boolean;
  forbidden: boolean;
  nodes?: Node[] | null;
}): HealthAlertLevel {
  if (input.role === "reseller" || !input.canReadNodes || input.forbidden) {
    return "none";
  }
  const attention = nodesNeedingAttention(input.nodes ?? []);
  if (attention.length === 0) return "none";
  return attention.some((entry) => entry.attention?.severity === "critical")
    ? "critical"
    : "warn";
}
