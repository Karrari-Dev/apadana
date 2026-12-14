import { describe, expect, it } from "vitest";
import { detectClientPlatform, displayAppHref, httpsHref, primaryAppPlatform, telegramHref } from "@/lib/subscription-apps";

describe("detectClientPlatform", () => {
  it("detects iPhone", () => {
    expect(detectClientPlatform("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)")).toBe("ios");
  });
  it("detects Android", () => {
    expect(detectClientPlatform("Mozilla/5.0 (Linux; Android 14; Pixel)")).toBe("android");
  });
  it("detects Windows", () => {
    expect(detectClientPlatform("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")).toBe("windows");
  });
});

describe("telegramHref", () => {
  it("accepts @username", () => {
    expect(telegramHref("@shop_support")).toBe("https://t.me/shop_support");
  });
  it("accepts username without @", () => {
    expect(telegramHref("shop_support")).toBe("https://t.me/shop_support");
  });
  it("accepts t.me without https", () => {
    expect(telegramHref("t.me/shop_support")).toBe("https://t.me/shop_support");
  });
  it("accepts telegram.me host", () => {
    expect(telegramHref("https://telegram.me/shop_support")).toBe("https://t.me/shop_support");
  });
  it("accepts t.me query strings", () => {
    expect(telegramHref("https://t.me/shopbot?start=join")).toBe("https://t.me/shopbot?start=join");
  });
  it("rejects javascript", () => {
    expect(telegramHref("javascript:alert(1)")).toBeNull();
  });
  it("rejects other hosts", () => {
    expect(telegramHref("https://evil.test/x")).toBeNull();
  });
});

describe("httpsHref", () => {
  it("accepts https store links", () => {
    expect(httpsHref("https://openvpn.net/client/")).toBe("https://openvpn.net/client/");
  });
  it("rejects javascript", () => {
    expect(httpsHref("javascript:alert(1)")).toBeNull();
  });
  it("rejects http", () => {
    expect(httpsHref("http://example.test/app")).toBeNull();
  });
  it("rejects fragments, whitespace, and markup characters", () => {
    expect(httpsHref("https://example.test/app#x")).toBeNull();
    expect(httpsHref("https://example.test/a b")).toBeNull();
    expect(httpsHref("https://example.test/app<script>")).toBeNull();
    expect(httpsHref("https://example.test/app\"onclick")).toBeNull();
  });
});

describe("primaryAppPlatform", () => {
  const row = {
    ios: "",
    android: "https://play.google.com/store/apps/details?id=x",
    windows: "https://example.test/win",
    macos: "",
    linux: "",
  };

  it("uses the detected platform when that link exists", () => {
    expect(primaryAppPlatform(row, "android")).toBe("android");
  });

  it("falls back to the first available store when the detected OS has no link", () => {
    expect(primaryAppPlatform(row, "ios")).toBe("android");
  });

  it("does not pick a primary when the OS is unknown", () => {
    expect(primaryAppPlatform(row, "unknown")).toBeNull();
  });
});

describe("displayAppHref", () => {
  it("fills an empty field from the official store and leaves a saved link unchanged", () => {
    const stored = { windows: "", android: "https://example.test/custom-android" };
    expect(displayAppHref(stored.windows, "wireguard", "windows")).toBe(
      "https://download.wireguard.com/windows-client/wireguard-installer.exe",
    );
    expect(displayAppHref(stored.android, "wireguard", "android")).toBe("https://example.test/custom-android");
    expect(displayAppHref("   ", "openvpn", "ios")).toBe("https://apps.apple.com/us/app/openvpn-connect/id590379981");
    expect(displayAppHref("", "anyconnect", "android")).toBe(
      "https://play.google.com/store/apps/details?id=com.cisco.anyconnect.vpn.android.avf",
    );
    expect(stored).toEqual({ windows: "", android: "https://example.test/custom-android" });
  });

  it("does not invent a link for L2TP or replace a saved value that is not https", () => {
    expect(displayAppHref("", "l2tp", "windows")).toBe("https://support.microsoft.com/en-us/windows/experience/connectivity-networking/connect-to-a-vpn-in-windows");
    expect(displayAppHref("", "l2tp", "windows", true)).toBeNull();
    expect(displayAppHref("https://example.test/guide", "l2tp", "windows", true)).toBeNull();
    expect(displayAppHref("not-a-url", "wireguard", "windows")).toBeNull();
  });

  it("keeps Windows in front when that device has a link", () => {
    const hrefs = {
      ios: displayAppHref("", "wireguard", "ios") ?? "",
      android: displayAppHref("", "wireguard", "android") ?? "",
      windows: displayAppHref("", "wireguard", "windows") ?? "",
      macos: displayAppHref("", "wireguard", "macos") ?? "",
      linux: displayAppHref("", "wireguard", "linux") ?? "",
    };
    expect(primaryAppPlatform(hrefs, "windows")).toBe("windows");
    expect(hrefs.windows).toBe("https://download.wireguard.com/windows-client/wireguard-installer.exe");
  });
});
