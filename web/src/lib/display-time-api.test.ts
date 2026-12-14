import { beforeEach, describe, expect, it, vi } from "vitest";

const { panelPublic, subscriptionSettingsPublic, isSubscriptionUiMode } = vi.hoisted(() => ({
  panelPublic: vi.fn(),
  subscriptionSettingsPublic: vi.fn(),
  isSubscriptionUiMode: vi.fn(),
}));

vi.mock("@/lib/api/endpoints", () => ({
  settingsApi: {
    panelPublic,
    subscriptionSettingsPublic,
  },
}));

vi.mock("@/lib/ui-mode", () => ({
  isSubscriptionUiMode,
}));

import { fetchDisplayTimePublic, shouldFetchSubscriptionDisplayTime } from "./display-time-api";

describe("shouldFetchSubscriptionDisplayTime", () => {
  it("uses subscription public on the customer portal path", () => {
    expect(
      shouldFetchSubscriptionDisplayTime("/rsub/abcdefghijklmnopqrstuvwxyz", false),
    ).toBe(true);
    expect(shouldFetchSubscriptionDisplayTime("/settings", false)).toBe(false);
  });

  it("uses subscription public when the dedicated sub UI is baked in", () => {
    expect(shouldFetchSubscriptionDisplayTime("/settings", true)).toBe(true);
  });
});

describe("fetchDisplayTimePublic", () => {
  beforeEach(() => {
    panelPublic.mockReset().mockResolvedValue({ path_prefix: "" });
    subscriptionSettingsPublic.mockReset().mockResolvedValue({ path_prefix: "sub", ui_port: 5668 });
    isSubscriptionUiMode.mockReturnValue(false);
  });

  it("uses panel public on the admin UI", () => {
    isSubscriptionUiMode.mockReturnValue(false);
    void fetchDisplayTimePublic();
    expect(panelPublic).toHaveBeenCalledOnce();
    expect(subscriptionSettingsPublic).not.toHaveBeenCalled();
  });

  it("uses subscription public on the customer portal UI", () => {
    isSubscriptionUiMode.mockReturnValue(true);
    void fetchDisplayTimePublic();
    expect(subscriptionSettingsPublic).toHaveBeenCalledOnce();
    expect(panelPublic).not.toHaveBeenCalled();
  });
});
