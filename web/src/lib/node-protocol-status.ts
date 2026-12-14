import type { StatusDotVariant } from "@/components/enterprise/status-dot";
import { protocolLabel } from "@/lib/protocol-labels";
import type { Node, NodeProtocolRuntime, NodeProtocolStatusSnapshot, ServiceStatus } from "@/types/api";

export type NodeProtocolId = "openvpn" | "wireguard" | "anyconnect" | "l2tp";

const PROTOCOL_ORDER: NodeProtocolId[] = ["openvpn", "wireguard", "anyconnect", "l2tp"];

export interface NodeProtocolStatus {
  id: NodeProtocolId;
  label: string;
  installed: boolean;
  serviceStatus: string | null;
  collectionReliable: boolean;
  sessions: number;
  variant: StatusDotVariant;
  statusText: string;
}

function metricsDetails(node: Node): Record<string, unknown> | null {
  const details = node.metrics?.details;
  return details && typeof details === "object" ? (details as Record<string, unknown>) : null;
}

function installedFromMetrics(node: Node): Set<NodeProtocolId> {
  const details = metricsDetails(node);
  const raw = details?.installed_protocols;
  if (!Array.isArray(raw)) return new Set();
  return new Set(raw.filter((p): p is NodeProtocolId => typeof p === "string" && PROTOCOL_ORDER.includes(p as NodeProtocolId)));
}

function inferInstalledFromNode(node: Node): Set<NodeProtocolId> {
  const inferred = new Set<NodeProtocolId>();
  const fromMetrics = installedFromMetrics(node);
  for (const id of fromMetrics) inferred.add(id);
  if (node.openvpn_port != null) inferred.add("openvpn");
  if (node.wireguard_port != null) inferred.add("wireguard");
  if (node.anyconnect_port != null) inferred.add("anyconnect");
  return inferred;
}

function installedProtocols(node: Node, live?: NodeProtocolStatusSnapshot | null): Set<NodeProtocolId> {
  if (live?.installed_protocols?.length) {
    return new Set(
      live.installed_protocols.filter((p): p is NodeProtocolId =>
        PROTOCOL_ORDER.includes(p as NodeProtocolId),
      ),
    );
  }
  const fromMetrics = installedFromMetrics(node);
  if (fromMetrics.size > 0) return fromMetrics;
  return inferInstalledFromNode(node);
}

function serviceMap(node: Node, live?: NodeProtocolStatusSnapshot | null): Map<string, ServiceStatus> {
  const map = new Map<string, ServiceStatus>();
  if (live?.protocols?.length) {
    for (const item of live.protocols) {
      map.set(item.id, { id: item.id, unit: item.unit, status: item.status });
    }
    return map;
  }
  const details = metricsDetails(node);
  const raw = details?.services;
  if (!Array.isArray(raw)) return map;
  for (const item of raw) {
    if (item && typeof item === "object" && typeof (item as ServiceStatus).id === "string") {
      const svc = item as ServiceStatus;
      map.set(svc.id, svc);
    }
  }
  return map;
}

function protocolMetrics(
  node: Node,
  protocol: NodeProtocolId,
  live?: NodeProtocolRuntime | null,
): { sessions: number; collectionReliable: boolean } {
  if (live) {
    return {
      sessions: live.sessions,
      collectionReliable: live.collection_reliable !== false,
    };
  }
  const details = metricsDetails(node);
  const raw = details?.protocols;
  if (!raw || typeof raw !== "object") {
    return { sessions: 0, collectionReliable: true };
  }
  const entry = (raw as Record<string, unknown>)[protocol];
  if (!entry || typeof entry !== "object") {
    return { sessions: 0, collectionReliable: true };
  }
  const obj = entry as Record<string, unknown>;
  return {
    sessions: typeof obj.sessions === "number" ? obj.sessions : 0,
    collectionReliable: obj.collection_reliable !== false,
  };
}

type TranslateFn = (key: string, vars?: Record<string, string | number>) => string;

const STATUS_FALLBACK: Record<string, string> = {
  "nodes.protocolStatus.notInstalled": "Not installed",
  "nodes.protocolStatus.nodeOffline": "Node offline",
  "nodes.protocolStatus.nodeFailed": "Node failed",
  "nodes.protocolStatus.installing": "Installing…",
  "nodes.protocolStatus.unknown": "Status unknown",
  "nodes.protocolStatus.collectorIssue": "Collector issue",
  "nodes.protocolStatus.running": "Running",
};

function tr(
  translate: TranslateFn | undefined,
  key: string,
  vars?: Record<string, string | number>,
): string {
  if (translate) return translate(key, vars);
  if (key === "nodes.protocolStatus.serviceInactive" && vars?.status) {
    return `Service ${vars.status}`;
  }
  return STATUS_FALLBACK[key] ?? key;
}

function deriveVariant(
  node: Node,
  installed: boolean,
  serviceStatus: string | null,
  collectionReliable: boolean,
  translate?: TranslateFn,
): { variant: StatusDotVariant; statusText: string } {
  if (!installed) {
    return { variant: "muted", statusText: tr(translate, "nodes.protocolStatus.notInstalled") };
  }
  if (node.status === "offline" || node.status === "failed") {
    return {
      variant: "danger",
      statusText: tr(
        translate,
        node.status === "offline" ? "nodes.protocolStatus.nodeOffline" : "nodes.protocolStatus.nodeFailed",
      ),
    };
  }
  if (node.status === "provisioning") {
    return { variant: "warning", statusText: tr(translate, "nodes.protocolStatus.installing") };
  }
  if (serviceStatus == null || serviceStatus === "unknown") {
    return { variant: "warning", statusText: tr(translate, "nodes.protocolStatus.unknown") };
  }
  if (serviceStatus !== "active") {
    return {
      variant: "danger",
      statusText: tr(translate, "nodes.protocolStatus.serviceInactive", { status: serviceStatus }),
    };
  }
  if (!collectionReliable) {
    return { variant: "warning", statusText: tr(translate, "nodes.protocolStatus.collectorIssue") };
  }
  return { variant: "success", statusText: tr(translate, "nodes.protocolStatus.running") };
}

export function parseNodeProtocolStatuses(
  node: Node,
  live?: NodeProtocolStatusSnapshot | null,
  translate?: TranslateFn,
): NodeProtocolStatus[] {
  const installed = installedProtocols(node, live);
  const services = serviceMap(node, live);
  const liveById = new Map(live?.protocols.map((p) => [p.id, p]) ?? []);

  return PROTOCOL_ORDER.map((id) => {
    const isInstalled = installed.has(id);
    const svc = services.get(id);
    const liveEntry = liveById.get(id);
    const { sessions, collectionReliable } = protocolMetrics(node, id, liveEntry);
    let serviceStatus = svc?.status ?? liveEntry?.status ?? null;
    if (id === "l2tp" && liveEntry?.status) {
      serviceStatus = liveEntry.status;
    }
    const { variant, statusText } = deriveVariant(
      node,
      isInstalled,
      serviceStatus,
      collectionReliable,
      translate,
    );

    return {
      id,
      label: protocolLabel(id),
      installed: isInstalled,
      serviceStatus,
      collectionReliable,
      sessions,
      variant,
      statusText,
    };
  });
}

export function hasProtocolDiagnostics(node: Node, live?: NodeProtocolStatusSnapshot | null): boolean {
  if (live?.protocols?.length) return true;
  const details = metricsDetails(node);
  return Boolean(details?.services || details?.installed_protocols || inferInstalledFromNode(node).size > 0);
}
