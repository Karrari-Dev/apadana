import { describe, expect, it } from "vitest";
import type { UserFormValues } from "@/components/users/user-form-dialog";
import { formValuesToUserPayload } from "@/lib/user-form-payload";
import { t } from "@/lib/i18n";
import { MAX_WIREGUARD_CONFIGS, wireGuardConfigCount } from "@/lib/wireguard-configs";

function values(max: number | null): UserFormValues {
  return {
    username: "devcount", note: "", data_limit_value: null, data_limit_unit: "GB", speed_limit_value: null, speed_limit_unit: "Mbps",
    max_connections: max, expiry_type: "none", expiry_days: null, expiry_date: "", openvpn_enabled: true, wireguard_enabled: true,
    anyconnect_enabled: false, l2tp_ipsec_enabled: false, node_ids: [1], is_active: true,
  } as unknown as UserFormValues;
}

describe("WireGuard configs follow max_connections", () => {
  it.each([
    [null, undefined, 1], [0, "strict", 1], [1, "strict", 1], [2, "strict", 2], [3, "soft", 3], [8, "strict", 8],
    [10, "strict", 10], [11, "strict", MAX_WIREGUARD_CONFIGS], [500, "strict", MAX_WIREGUARD_CONFIGS], [4, "unlimited", 1], [2.5, "strict", 1],
  ] as const)("max_connections %s mode %s gives %s configs", (max, mode, want) => {
    expect(wireGuardConfigCount(max, mode)).toBe(want);
  });

  it.each(["create", "edit"] as const)("the %s payload sends max_connections and no separate device count", (mode) => {
    const payload = formValuesToUserPayload(values(2), mode) as Record<string, unknown>;
    expect(payload.max_connections).toBe(2);
    expect("wireguard_devices" in payload).toBe(false);
    const cleared = formValuesToUserPayload(values(null), mode) as Record<string, unknown>;
    expect(cleared.max_connections).toBeNull();
    expect("wireguard_devices" in cleared).toBe(false);
  });

  it("the form hint names the derived count in both languages", () => {
    expect(t("en", "users.form.wireguardConfigs", { count: 2 })).toContain("2");
    expect(t("fa", "users.form.wireguardConfigs", { count: 2 })).toContain("2");
  });
});
