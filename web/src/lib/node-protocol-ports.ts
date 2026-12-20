import { protocolBadge } from "@/lib/protocol-labels";
import {
  parseNodeProtocolStatuses,
  type NodeProtocolId,
} from "@/lib/node-protocol-status";
import type { Node } from "@/types/api";

export interface NodeProtocolPortLine {
  id: NodeProtocolId;
  badge: string;
  text: string;
  usesPanelDefault: boolean;
}

const L2TP_PORTS = "500 · 4500 · 1701";

function hasPortConfigured(node: Node, id: NodeProtocolId): boolean {
  switch (id) {
    case "openvpn":
      return node.openvpn_port != null;
    case "wireguard":
      return node.wireguard_port != null;
    case "anyconnect":
      return node.anyconnect_port != null || node.anyconnect_port_udp != null;
    case "l2tp":
      return false;
  }
}

function formatPortLine(node: Node, id: NodeProtocolId): { text: string; usesPanelDefault: boolean } {
  switch (id) {
    case "openvpn": {
      if (node.openvpn_port == null) return { text: "", usesPanelDefault: true };
      const transport = (node.openvpn_transport ?? "udp").toLowerCase();
      if (transport === "both") {
        const tcp = node.openvpn_tcp_port ?? 1195;
        return { text: `${node.openvpn_port}/udp · ${tcp}/tcp`, usesPanelDefault: false };
      }
      return { text: `${node.openvpn_port}/${transport}`, usesPanelDefault: false };
    }
    case "wireguard": {
      if (node.wireguard_port == null) return { text: "", usesPanelDefault: true };
      return { text: `${node.wireguard_port}/udp`, usesPanelDefault: false };
    }
    case "anyconnect": {
      const tcp = node.anyconnect_port;
      const udp = node.anyconnect_port_udp;
      if (tcp == null && udp == null) return { text: "", usesPanelDefault: true };
      const parts: string[] = [];
      if (tcp != null) parts.push(`${tcp}/tcp`);
      if (udp != null) parts.push(`${udp}/udp`);
      return { text: parts.join(" · "), usesPanelDefault: false };
    }
    case "l2tp":
      return { text: L2TP_PORTS, usesPanelDefault: false };
  }
}


export function nodeProtocolPortLines(node: Node): NodeProtocolPortLine[] {
  const statuses = parseNodeProtocolStatuses(node, null);
  const lines: NodeProtocolPortLine[] = [];

  for (const status of statuses) {
    const installed = status.installed || hasPortConfigured(node, status.id);
    if (!installed) continue;

    const { text, usesPanelDefault } = formatPortLine(node, status.id);
    lines.push({
      id: status.id,
      badge: protocolBadge(status.id),
      text,
      usesPanelDefault,
    });
  }

  return lines;
}

export function nodeProtocolPortsSummary(
  lines: NodeProtocolPortLine[],
  panelDefaultLabel: string,
): string {
  if (lines.length === 0) return "—";
  return lines
    .map((line) => {
      const port = line.usesPanelDefault && !line.text ? panelDefaultLabel : line.text || "—";
      return `${line.badge} ${port}`;
    })
    .join(" · ");
}
