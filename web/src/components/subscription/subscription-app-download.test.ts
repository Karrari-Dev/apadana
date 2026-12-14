import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { SubscriptionAppLinks } from "@/types/api";

vi.mock("@/components/providers/i18n-provider", async () => {
  const { t } = await import("@/lib/i18n");
  return { useI18n: () => ({ t: (key: string, vars?: Record<string, string | number>) => t("en", key, vars), locale: "en" }) };
});
vi.mock("@/components/ui/button", () => ({ Button: "button" }));

import { ProtocolAppDownload } from "./subscription-apps-card";

const windows = "Mozilla/5.0 (Windows NT 10.0; Win64; x64)";
const empty = { openvpn: {}, wireguard: {}, anyconnect: {}, l2tp: {} } as SubscriptionAppLinks;
let view: ReactTestRenderer | undefined;

function hrefs() {
  return view!.root.findAllByType("a").map((node) => node.props.href as string);
}

beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("navigator", { userAgent: windows });
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined;
  vi.unstubAllGlobals();
});

describe("protocol app download", () => {
  it("shows only the Windows download until other systems are opened", async () => {
    const apps = { ...empty, wireguard: { ...empty.wireguard, windows: "", android: "" } };
    await act(async () => {
      view = create(createElement(ProtocolAppDownload, { protocol: "wireguard", apps }));
    });
    expect(hrefs()).toEqual(["https://download.wireguard.com/windows-client/wireguard-installer.exe"]);
    expect(JSON.stringify(view!.toJSON())).toContain("Download app for Windows");
    expect(apps.wireguard.windows).toBe("");
    await act(async () => { view!.root.findByProps({ "data-subscription-apps-other": "wireguard" }).props.onClick(); });
    expect(hrefs()[0]).toBe("https://download.wireguard.com/windows-client/wireguard-installer.exe");
    expect(hrefs()).toContain("https://play.google.com/store/apps/details?id=com.wireguard.android");
    expect(apps.wireguard.android).toBe("");
  });

  it("keeps a saved link in front of the official store", async () => {
    const apps = {
      ...empty,
      openvpn: { ...empty.openvpn, windows: "https://example.test/saved-windows" },
    };
    await act(async () => {
      view = create(createElement(ProtocolAppDownload, { protocol: "openvpn", apps }));
    });
    expect(hrefs()).toEqual(["https://example.test/saved-windows"]);
    expect(apps.openvpn.windows).toBe("https://example.test/saved-windows");
  });

  it("shows platform-specific L2TP setup instead of claiming there is a separate app", async () => {
    await act(async () => {
      view = create(createElement(ProtocolAppDownload, { protocol: "l2tp", apps: empty }));
    });
    expect(hrefs()).toEqual(["https://support.microsoft.com/en-us/windows/experience/connectivity-networking/connect-to-a-vpn-in-windows"]);
    expect(JSON.stringify(view!.toJSON())).toContain("Setup guide for Windows");
    expect(JSON.stringify(view!.toJSON())).toContain("Availability varies on Android");
  });

  it("does not show the hidden platform default or custom link", async () => {
    const apps = { ...empty, l2tp: { ...empty.l2tp, windows: "https://example.test/hidden", hidden: { windows: true } } };
    await act(async () => {
      view = create(createElement(ProtocolAppDownload, { protocol: "l2tp", apps }));
    });
    expect(hrefs()).not.toContain("https://example.test/hidden");
    expect(hrefs()).not.toContain("https://support.microsoft.com/en-us/windows/experience/connectivity-networking/connect-to-a-vpn-in-windows");
    expect(hrefs().length).toBe(4);
  });
});
