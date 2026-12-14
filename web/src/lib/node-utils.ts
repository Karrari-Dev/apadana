import type { Node } from "@/types/api";

export const PANEL_HOST_LABEL = "Panel";

export function isPanelHost(node: Node): boolean {
  if (node.is_panel_host) return true;
  try {
    const host = new URL(node.agent_endpoint).hostname.toLowerCase();
    return host === "127.0.0.1" || host === "localhost" || host === "::1";
  } catch {
    return node.agent_endpoint.includes("127.0.0.1") || node.agent_endpoint.includes("localhost");
  }
}

export const isLocalNode = isPanelHost;

export function assignableEdgeNodes(nodes: Node[]): Node[] {
  return nodes.filter((n) => !isPanelHost(n));
}

export function assignablePlacementNodes(nodes: Node[]): Node[] {
  return [...nodes];
}

export function nodesAllowedForReseller(
  nodes: Node[],
  allowedNodeIds: number[] | null | undefined,
): Node[] {
  if (!allowedNodeIds || allowedNodeIds.length === 0) return nodes;
  const allowed = new Set(allowedNodeIds);
  return nodes.filter((node) => allowed.has(node.id));
}

export function nodeDisplayName(
  node: Pick<Node, "name" | "agent_endpoint" | "display_name" | "is_panel_host">,
): string {
  if (node.display_name) return node.display_name;
  return isPanelHost(node as Node) ? PANEL_HOST_LABEL : node.name;
}

export function splitNodes(nodes: Node[]) {
  const local = nodes.find(isPanelHost);
  const remote = nodes.filter((n) => !isPanelHost(n));
  return { local, remote };
}

export function exportNodesForUser(nodes: Node[]): Node[] {
  const { local } = splitNodes(nodes);
  if (local) return [local];
  return nodes.length > 0 ? [nodes[0]] : [];
}

export function metricFromNode(node: Node | undefined, key: string): number | null {
  if (!node?.metrics) return null;
  const raw = node.metrics[key];
  if (typeof raw === "number") return raw;
  const details = node.metrics.details;
  if (details && typeof details === "object" && key in (details as Record<string, unknown>)) {
    const nested = (details as Record<string, unknown>)[key];
    if (typeof nested === "number") return nested;
  }
  return null;
}
