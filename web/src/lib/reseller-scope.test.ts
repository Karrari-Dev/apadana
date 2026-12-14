import { describe, expect, it } from "vitest";
import {
  emptyResellerAllowed,
  findShopByAdminId,
  actorNodesScopeKey,
  ownerShopCatalog,
  resolveActorProtocolCatalog,
  shopCatalogBlocksSubmit,
  shopListStatus,
  shopNodesScopeKey,
  unrestrictedShopCatalog,
} from "@/lib/reseller-scope";

describe("shopListStatus", () => {
  it("treats a disabled React Query as idle, not loading", () => {
    expect(shopListStatus({ status: "pending", fetchStatus: "idle" })).toBe("idle");
  });

  it("keeps success while a background refetch is in flight", () => {
    expect(shopListStatus({ status: "success", fetchStatus: "fetching" })).toBe("success");
  });

  it("maps error and first fetch separately", () => {
    expect(shopListStatus({ status: "error", fetchStatus: "idle" })).toBe("error");
    expect(shopListStatus({ status: "pending", fetchStatus: "fetching" })).toBe("pending");
  });
});

describe("ownerShopCatalog", () => {
  it("never waits on GET /resellers for a reseller session", () => {
    expect(
      ownerShopCatalog({
        isReseller: true,
        shopAdminId: 44,
        listStatus: "pending",
        shop: { allowed_protocols: ["openvpn"] },
      }),
    ).toEqual(unrestrictedShopCatalog());
  });

  it("leaves the owner unrestricted when no shop is in context", () => {
    expect(
      ownerShopCatalog({
        isReseller: false,
        shopAdminId: null,
        listStatus: "idle",
      }),
    ).toEqual(unrestrictedShopCatalog());
  });

  it("keeps the owner save button blocked until the shop row loads", () => {
    const catalog = ownerShopCatalog({
      isReseller: false,
      shopAdminId: 7,
      listStatus: "pending",
    });
    expect(catalog).toEqual({ pending: true, failed: false, allowedProtocols: undefined });
    expect(shopCatalogBlocksSubmit(catalog)).toBe(true);
  });

  it("fails closed when the owner list errors or never runs", () => {
    expect(
      ownerShopCatalog({
        isReseller: false,
        shopAdminId: 7,
        listStatus: "error",
      }),
    ).toEqual({ pending: false, failed: true, allowedProtocols: undefined });
    expect(
      ownerShopCatalog({
        isReseller: false,
        shopAdminId: 7,
        listStatus: "idle",
      }),
    ).toEqual({ pending: false, failed: true, allowedProtocols: undefined });
  });

  it("fails closed when the list is ready but the shop row is missing", () => {
    expect(
      ownerShopCatalog({
        isReseller: false,
        shopAdminId: 7,
        listStatus: "success",
      }),
    ).toEqual({ pending: false, failed: true, allowedProtocols: undefined });
  });

  it("pins the shop catalog after the owner list is ready", () => {
    const protocols = ["wireguard", "l2tp"];
    expect(
      ownerShopCatalog({
        isReseller: false,
        shopAdminId: 7,
        listStatus: "success",
        shop: { allowed_protocols: protocols },
      }),
    ).toEqual({ pending: false, failed: false, allowedProtocols: protocols });
  });

  it("keeps a cached shop catalog if a later refetch errors", () => {
    const catalog = ownerShopCatalog({
      isReseller: false,
      shopAdminId: 7,
      listStatus: "error",
      shop: { allowed_protocols: ["openvpn"] },
    });
    expect(catalog.failed).toBe(false);
    expect(catalog.allowedProtocols).toEqual(["openvpn"]);
    expect(shopCatalogBlocksSubmit(catalog)).toBe(false);
  });

  it("treats a ready shop with no protocols as an empty catalog", () => {
    expect(
      ownerShopCatalog({
        isReseller: false,
        shopAdminId: 7,
        listStatus: "success",
        shop: { allowed_protocols: null },
      }),
    ).toEqual({ pending: false, failed: false, allowedProtocols: [] });
    expect(
      ownerShopCatalog({
        isReseller: false,
        shopAdminId: 7,
        listStatus: "success",
        shop: { allowed_protocols: null },
      }).allowedProtocols,
    ).toBe(emptyResellerAllowed());
  });
});

describe("resolveActorProtocolCatalog", () => {
  it("returns an empty catalog while the owner shop list is blocked", () => {
    expect(
      resolveActorProtocolCatalog(
        { pending: true, failed: false, allowedProtocols: ["openvpn"] },
        ["wireguard"],
      ),
    ).toEqual([]);
    expect(
      resolveActorProtocolCatalog(
        { pending: false, failed: true, allowedProtocols: undefined },
        null,
      ),
    ).toEqual([]);
  });

  it("prefers the shop catalog, then the actor catalog", () => {
    expect(
      resolveActorProtocolCatalog(
        { pending: false, failed: false, allowedProtocols: ["l2tp"] },
        ["openvpn"],
      ),
    ).toEqual(["l2tp"]);
    expect(resolveActorProtocolCatalog(unrestrictedShopCatalog(), ["wireguard"])).toEqual([
      "wireguard",
    ]);
    expect(resolveActorProtocolCatalog(unrestrictedShopCatalog(), null)).toBeNull();
  });
});

describe("shopNodesScopeKey", () => {
  it("uses a stable mine key when there is no shop", () => {
    expect(shopNodesScopeKey(null, { pending: true, failed: false })).toBe("mine");
    expect(shopNodesScopeKey(undefined, { pending: false, failed: false })).toBe("mine");
  });

  it("changes when the owner shop list settles", () => {
    expect(shopNodesScopeKey(9, { pending: true, failed: false })).toBe("shop-9-pending");
    expect(shopNodesScopeKey(9, { pending: false, failed: true })).toBe("shop-9-failed");
    expect(shopNodesScopeKey(9, { pending: false, failed: false })).toBe("shop-9-ready");
  });
});

describe("actorNodesScopeKey", () => {
  it("keeps reseller forms on the self scope", () => {
    expect(actorNodesScopeKey(true, 44, { pending: true, failed: false })).toBe("mine");
  });

  it("uses the shop key for the owner", () => {
    expect(actorNodesScopeKey(false, 9, { pending: false, failed: false })).toBe("shop-9-ready");
  });
});

describe("findShopByAdminId", () => {
  it("returns the matching shop row", () => {
    const shops = [
      { admin_id: 3, allowed_protocols: ["openvpn"] },
      { admin_id: 9, allowed_protocols: ["wireguard"] },
    ];
    expect(findShopByAdminId(shops, 9)?.allowed_protocols).toEqual(["wireguard"]);
    expect(findShopByAdminId(shops, 4)).toBeUndefined();
    expect(findShopByAdminId(shops, null)).toBeUndefined();
  });
});
