import { readFileSync } from "node:fs";
import { createElement, useState } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { describe, expect, it, vi } from "vitest";
import type { SubscriptionAppVisibility } from "@/types/api";
import { ResellerSubAppVisibility } from "./reseller-sub-app-visibility";

vi.mock("@/components/providers/i18n-provider", async () => {
  const { t } = await import("@/lib/i18n");
  return { useI18n: () => ({ t: (key: string) => t("fa", key) }) };
});
vi.mock("@/components/ui/checkbox", () => ({ Checkbox: "mock-checkbox" }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));

const read = (file: string) => readFileSync(new URL(file, import.meta.url), "utf8");

describe("reseller Customer Page app visibility", () => {
  it("uses its own permissions-aware card and saves to the reseller self endpoint", () => {
    const panel = read("./settings-sub-appearance-panel.tsx");
    const api = read("../../lib/api/endpoints.ts");
    expect(panel).toMatch(/scope === "reseller" && resellerAppVisibility[^>]+<ResellerSubAppVisibility/);
    expect(panel).toContain("resellersApi.updateSubAppVisibility");
    expect(panel).toContain("resellerAppVisibilityRef.current");
    expect(api).toContain('"/resellers/me/sub-appearance/app-visibility"');
    expect(api).toContain('"/settings/panel/sub-appearance/apps"');
  });

  it("preserves other platform choices while showing a hidden link and hiding another", async () => {
    vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
    let view: ReactTestRenderer | undefined;
    const save = vi.fn();
    const untouched = { anyconnect: { linux: true }, wireguard: { windows: true } };
    function Fixture() {
      const [value, setValue] = useState<SubscriptionAppVisibility>(untouched);
      return createElement(ResellerSubAppVisibility, {
        value, protocols: ["wireguard", "anyconnect"], platforms: ["windows", "linux"],
        disabled: false, dirty: value !== untouched, onChange: setValue, onSave: () => save(value),
      });
    }
    try {
      await act(async () => { view = create(createElement(Fixture)); });
      const checkbox = (suffix: string) => view!.root.findAll((node) =>
        typeof node.props.id === "string" && node.props.id.endsWith(suffix) && typeof node.props.onCheckedChange === "function",
      ).at(-1)!;
      const button = () => view!.root.findByType("button");
      expect(checkbox("-wireguard-windows").props.checked).toBe(true);
      expect(checkbox("-wireguard-linux").props.checked).toBe(false);
      expect(button().props.disabled).toBe(true);
      await act(async () => { checkbox("-wireguard-windows").props.onCheckedChange(false); });
      await act(async () => { checkbox("-wireguard-linux").props.onCheckedChange(true); });
      expect(checkbox("-wireguard-windows").props.checked).toBe(false);
      expect(checkbox("-wireguard-linux").props.checked).toBe(true);
      expect(checkbox("-anyconnect-linux").props.checked).toBe(true);
      expect(button().props.disabled).toBe(false);
      expect(JSON.stringify(view!.toJSON())).toContain("ذخیره نمایش لینک‌ها");
      await act(async () => { button().props.onClick(); });
      expect(save).toHaveBeenCalledWith({ wireguard: { linux: true }, anyconnect: { linux: true } });
      expect(untouched.wireguard.windows).toBe(true);
    } finally {
      if (view) await act(async () => view!.unmount());
      vi.unstubAllGlobals();
    }
  });
});
