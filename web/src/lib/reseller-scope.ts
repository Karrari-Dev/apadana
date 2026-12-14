
export const RESELLER_PROTOCOL_IDS = ["openvpn", "wireguard", "anyconnect", "l2tp"] as const;
export type ResellerProtocolId = (typeof RESELLER_PROTOCOL_IDS)[number];

const EMPTY_ALLOWED: string[] = [];

export function canonicalResellerProtocol(id: string): ResellerProtocolId | null {
  const key = id.trim().toLowerCase();
  if (key === "l2tp_ipsec") return "l2tp";
  if (key === "openvpn" || key === "wireguard" || key === "anyconnect" || key === "l2tp") {
    return key;
  }
  return null;
}


export function isResellerProtocolAllowed(
  allowed: readonly string[] | null | undefined,
  protocol: string,
): boolean {
  if (allowed == null) return true;
  const want = canonicalResellerProtocol(protocol);
  if (!want) return false;
  return allowed.some((item) => canonicalResellerProtocol(item) === want);
}

export function filterResellerProtocols<T extends string>(
  protocols: readonly T[],
  allowed: readonly string[] | null | undefined,
): T[] {
  return protocols.filter((protocol) => isResellerProtocolAllowed(allowed, protocol));
}

export function emptyResellerAllowed(): string[] {
  return EMPTY_ALLOWED;
}

export type ShopListStatus = "idle" | "pending" | "success" | "error";

export type OwnerShopCatalog = {
  pending: boolean;
  failed: boolean;

  allowedProtocols: string[] | undefined;
};

const UNRESTRICTED_CATALOG: OwnerShopCatalog = {
  pending: false,
  failed: false,
  allowedProtocols: undefined,
};
const PENDING_CATALOG: OwnerShopCatalog = {
  pending: true,
  failed: false,
  allowedProtocols: undefined,
};
const FAILED_CATALOG: OwnerShopCatalog = {
  pending: false,
  failed: true,
  allowedProtocols: undefined,
};
const EMPTY_SHOP_CATALOG: OwnerShopCatalog = {
  pending: false,
  failed: false,
  allowedProtocols: EMPTY_ALLOWED,
};

export function unrestrictedShopCatalog(): OwnerShopCatalog {
  return UNRESTRICTED_CATALOG;
}

export function shopCatalogBlocksSubmit(catalog: OwnerShopCatalog): boolean {
  return catalog.pending || catalog.failed;
}

export function resolveActorProtocolCatalog(
  catalog: OwnerShopCatalog,
  actorAllowed: string[] | null,
): string[] | null {
  if (shopCatalogBlocksSubmit(catalog)) return EMPTY_ALLOWED;
  return catalog.allowedProtocols ?? actorAllowed;
}

export function shopListStatus(query: {
  status: "pending" | "error" | "success";
  fetchStatus: "fetching" | "paused" | "idle";
}): ShopListStatus {
  if (query.status === "error") return "error";
  if (query.status === "success") return "success";
  if (query.fetchStatus === "idle") return "idle";
  return "pending";
}

export function findShopByAdminId<T extends { admin_id: number }>(
  shops: readonly T[] | null | undefined,
  shopAdminId: number | null | undefined,
): T | undefined {
  if (shopAdminId == null || !shops?.length) return undefined;
  return shops.find((item) => item.admin_id === shopAdminId);
}


export function ownerShopCatalog(args: {
  isReseller: boolean;
  shopAdminId: number | null | undefined;
  listStatus: ShopListStatus;
  shop?: { allowed_protocols?: readonly string[] | null } | null;
}): OwnerShopCatalog {
  if (args.isReseller || args.shopAdminId == null) {
    return UNRESTRICTED_CATALOG;
  }
  if (args.shop != null) {
    const protocols = args.shop.allowed_protocols;
    if (protocols == null) return EMPTY_SHOP_CATALOG;
    return {
      pending: false,
      failed: false,
      allowedProtocols: Array.isArray(protocols) ? (protocols as string[]) : [...protocols],
    };
  }
  if (args.listStatus === "pending") return PENDING_CATALOG;
  return FAILED_CATALOG;
}

export function shopNodesScopeKey(
  shopAdminId: number | null | undefined,
  catalog: Pick<OwnerShopCatalog, "pending" | "failed">,
): string {
  if (shopAdminId == null) return "mine";
  if (catalog.pending) return `shop-${shopAdminId}-pending`;
  if (catalog.failed) return `shop-${shopAdminId}-failed`;
  return `shop-${shopAdminId}-ready`;
}

export function actorNodesScopeKey(
  isReseller: boolean,
  shopAdminId: number | null | undefined,
  catalog: Pick<OwnerShopCatalog, "pending" | "failed">,
): string {
  if (isReseller) return "mine";
  return shopNodesScopeKey(shopAdminId, catalog);
}
