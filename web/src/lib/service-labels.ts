
export type ServiceLabelTranslate = (key: string) => string;

export function managedServiceLabel(id: string, t: ServiceLabelTranslate): string {
  if (id === "panel") return t("dashboard.server.servicePanel");
  if (id === "local-node") return t("dashboard.server.serviceLocalNode");
  if (id === "postgresql") return t("dashboard.server.serviceDatabase");
  if (id === "network") return t("dashboard.server.serviceNetwork");
  if (id === "worker") return t("dashboard.server.serviceWorker");
  if (id === "agent") return t("dashboard.server.serviceAgent");
  if (id === "gateway") return t("dashboard.server.serviceGateway");
  if (id === "openvpn") return t("dashboard.server.serviceOpenvpn");
  if (id === "wireguard") return t("dashboard.server.serviceWireguard");
  if (id === "anyconnect") return t("dashboard.server.serviceAnyconnect");
  if (id === "l2tp" || id === "ipsec") return t("dashboard.server.serviceL2tp");
  return id;
}
