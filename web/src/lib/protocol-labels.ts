
export const PROTOCOL_LABELS: Record<string, string> = {
  openvpn: "OpenVPN",
  wireguard: "WireGuard",
  anyconnect: "Cisco AnyConnect",
  l2tp: "L2TP/IPsec",
  l2tp_ipsec: "L2TP/IPsec",
};

export const PROTOCOL_BADGES: Record<string, string> = {
  openvpn: "OVPN",
  wireguard: "WG",
  anyconnect: "Cisco",
  l2tp: "L2TP",
  l2tp_ipsec: "L2TP",
};

export function protocolLabel(protocol: string): string {
  return PROTOCOL_LABELS[protocol] ?? protocol.replace(/_/g, "/");
}

export function protocolBadge(protocol: string): string {
  return PROTOCOL_BADGES[protocol] ?? protocol.toUpperCase();
}
