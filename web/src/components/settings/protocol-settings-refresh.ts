import type { ProtocolId, ProtocolListResponse, ProtocolSettingsRead } from "@/types/api";

export function protocolEndpointMatches(saved: ProtocolSettingsRead, observed: ProtocolSettingsRead): boolean {
  if (saved.protocol === "l2tp") return true;
  if (saved.port != null && observed.applied_port !== saved.port) return false;
  if (saved.protocol === "anyconnect" && saved.port_udp != null && observed.applied_port_udp !== saved.port_udp) return false;
  if (saved.protocol === "openvpn" && saved.transport === "both" && saved.port_tcp != null && observed.applied_port_tcp !== saved.port_tcp) return false;
  return saved.protocol !== "openvpn" || saved.transport == null || observed.applied_transport === saved.transport;
}

export function mergeProtocolStatus(current: ProtocolSettingsRead, observed: ProtocolSettingsRead): ProtocolSettingsRead {
  return {
    ...current,
    installed: observed.installed,
    service_status: current.service_status === "activating" && observed.service_status === "active"
      && !protocolEndpointMatches(current, observed) ? "activating" : observed.service_status,
    applied_port: observed.applied_port,
    applied_port_tcp: observed.applied_port_tcp,
    applied_port_udp: observed.applied_port_udp,
    applied_transport: observed.applied_transport,
  };
}

export async function refreshProtocolSettings(
  cache: () => ProtocolListResponse | undefined,
  readAll: () => Promise<ProtocolListResponse>,
  readOne: (id: ProtocolId) => Promise<ProtocolSettingsRead>,
): Promise<ProtocolListResponse> {
  const before = cache();
  const pending = before?.protocols.filter((item) => item.service_status === "activating") ?? [];
  if (!pending.length) return readAll();
  const observed = await Promise.all(pending.map((item) => readOne(item.protocol)));
  const latest = cache() ?? before!;
  return { protocols: latest.protocols.map((item) => {
    const original = before!.protocols.find((row) => row.protocol === item.protocol);
    if (item !== original) return item;
    const status = observed.find((row) => row.protocol === item.protocol);
    return status ? mergeProtocolStatus(item, status) : item;
  }) };
}
