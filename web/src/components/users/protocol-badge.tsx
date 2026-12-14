import { cn } from "@/lib/utils";
import { protocolBadge } from "@/lib/protocol-labels";
import { isResellerProtocolAllowed } from "@/lib/reseller-scope";

const PROTOCOL_CLASS: Record<string, string> = {
  openvpn: "protocol-openvpn",
  wireguard: "protocol-wireguard",
  anyconnect: "protocol-cisco",
  l2tp: "protocol-l2tp",
  l2tp_ipsec: "protocol-l2tp",
};

const PROTOCOL_CARD_CLASS: Record<string, string> = {
  openvpn: "protocol-card-openvpn",
  wireguard: "protocol-card-wireguard",
  anyconnect: "protocol-card-cisco",
  l2tp: "protocol-card-l2tp",
  l2tp_ipsec: "protocol-card-l2tp",
};

export function protocolCardClass(protocol: string): string {
  return PROTOCOL_CARD_CLASS[protocol] ?? "";
}

interface ProtocolBadgeProps {
  protocol: string;
  className?: string;
}

export function ProtocolBadge({ protocol, className }: ProtocolBadgeProps) {
  const styleClass = PROTOCOL_CLASS[protocol] ?? "";
  return (
    <span className={cn("protocol-badge", styleClass, className)}>
      {protocolBadge(protocol)}
    </span>
  );
}

interface UserProtocolBadgesProps {
  user: {
    openvpn_enabled: boolean;
    wireguard_enabled: boolean;
    anyconnect_enabled: boolean;
    l2tp_ipsec_enabled: boolean;
  };
  className?: string;
  allowedProtocols?: string[] | null;
}

export function UserProtocolBadges({ user, className, allowedProtocols }: UserProtocolBadgesProps) {
  const show = (protocol: string, enabled: boolean) =>
    enabled && isResellerProtocolAllowed(allowedProtocols, protocol);
  return (
    <div className={cn("flex flex-wrap gap-1", className)}>
      {show("openvpn", user.openvpn_enabled) && <ProtocolBadge protocol="openvpn" />}
      {show("wireguard", user.wireguard_enabled) && <ProtocolBadge protocol="wireguard" />}
      {show("anyconnect", user.anyconnect_enabled) && <ProtocolBadge protocol="anyconnect" />}
      {show("l2tp", user.l2tp_ipsec_enabled) && <ProtocolBadge protocol="l2tp_ipsec" />}
    </div>
  );
}
