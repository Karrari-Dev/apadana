import { createElement } from "react";
import { act, create, type ReactTestRenderer, type ReactTestInstance } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const api = vi.hoisted(() => ({ mfaStatus: vi.fn(), mfaSetup: vi.fn(), mfaEnable: vi.fn(), mfaDisable: vi.fn() }));
const toast = vi.hoisted(() => ({ message: vi.fn(), error: vi.fn(), success: vi.fn() }));
const copy = vi.hoisted(() => ({ run: vi.fn() }));
vi.mock("@/lib/api/endpoints", () => ({ authApi: api }));
vi.mock("sonner", () => ({ toast }));
vi.mock("@/lib/copy-text", () => ({ copyTextToClipboard: copy.run }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: (key: string) => key }) }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({
  Card: "section", CardContent: "div", CardDescription: "p", CardHeader: "header", CardTitle: "h2",
}));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
import { SettingsMfaPanel } from "./settings-mfa-panel";

let view: ReactTestRenderer | undefined;
function text(node: ReactTestInstance | string): string {
  return typeof node === "string" ? node : node.children.map(text).join("");
}
const rendered = () => text(view!.root);
const buttons = (label: string) => view!.root.findAll((node) => node.type === "button" && text(node) === label);
const alerts = () => view!.root.findAll((node) => node.props.role === "alert");
async function mount() { await act(async () => { view = create(createElement(SettingsMfaPanel)); }); }
async function retry() {
  const available = buttons("common.retry");
  expect(available).toHaveLength(1);
  expect(available[0].props.disabled).not.toBe(true);
  await act(async () => { await available[0].props.onClick(); });
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.resetAllMocks();
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  for (const mutation of [api.mfaSetup, api.mfaEnable, api.mfaDisable, copy.run]) {
    expect(mutation).not.toHaveBeenCalled();
  }
});

describe("P4-H11 MFA status read failure", () => {
  it("shows unknown/error instead of presenting a failed GET as disabled", async () => {
    api.mfaStatus.mockRejectedValue(new Error("synthetic status read failure"));
    await mount();
    expect(rendered()).not.toContain("settingsMfa.descriptionDisabled");
    expect(rendered()).not.toContain("settingsMfa.descriptionEnabled");
    expect(rendered()).not.toContain("settingsMfa.statusEnabled");
    expect(alerts()).toHaveLength(1);
  });
  it("does not expose the disabled-state setup action before status is known", async () => {
    api.mfaStatus.mockRejectedValue(new Error("synthetic status read failure"));
    await mount();
    expect(buttons("settingsMfa.setupButton")).toHaveLength(0);
    expect(buttons("settingsMfa.disableButton")).toHaveLength(0);
  });
  it("keeps failed retries unknown and recovers the actual enabled state", async () => {
    api.mfaStatus.mockRejectedValueOnce(new Error("first synthetic failure"))
      .mockRejectedValueOnce(new Error("second synthetic failure"))
      .mockResolvedValue({ enabled: true });
    await mount();
    await retry();
    expect(api.mfaStatus).toHaveBeenCalledTimes(2);
    expect(alerts()).toHaveLength(1);
    expect(buttons("settingsMfa.setupButton")).toHaveLength(0);
    await retry();
    expect(api.mfaStatus).toHaveBeenCalledTimes(3);
    expect(alerts()).toHaveLength(0);
    expect(rendered()).toContain("settingsMfa.descriptionEnabled");
    expect(rendered()).toContain("settingsMfa.statusEnabled");
    expect(buttons("settingsMfa.disableButton")).toHaveLength(1);
    expect(buttons("settingsMfa.setupButton")).toHaveLength(0);
  });
  it("retains a successfully read enabled account's existing display", async () => {
    api.mfaStatus.mockResolvedValue({ enabled: true });
    await mount();
    expect(rendered()).toContain("settingsMfa.descriptionEnabled");
    expect(rendered()).toContain("settingsMfa.statusEnabled");
    expect(buttons("settingsMfa.disableButton")).toHaveLength(1);
    expect(buttons("settingsMfa.setupButton")).toHaveLength(0);
  });
  it("retains a successfully read disabled account's existing setup action", async () => {
    api.mfaStatus.mockResolvedValue({ enabled: false });
    await mount();
    expect(rendered()).toContain("settingsMfa.descriptionDisabled");
    expect(buttons("settingsMfa.setupButton")).toHaveLength(1);
    expect(buttons("settingsMfa.disableButton")).toHaveLength(0);
  });
  it("retains the pending-load display until a successful status response arrives", async () => {
    let resolve!: (status: { enabled: boolean }) => void;
    api.mfaStatus.mockReturnValue(new Promise<{ enabled: boolean }>((done) => { resolve = done; }));
    await mount();
    expect(rendered()).toContain("common.loading");
    expect(rendered()).not.toContain("settingsMfa.descriptionDisabled");
    expect(buttons("settingsMfa.setupButton")).toHaveLength(0);
    await act(async () => { resolve({ enabled: true }); });
    expect(rendered()).toContain("settingsMfa.statusEnabled");
  });
});


it("identifies each missing disable credential without calling the API", async () => {
  api.mfaStatus.mockResolvedValue({ enabled: true });
  await mount();
  await act(async () => buttons("settingsMfa.disableButton")[0].props.onClick());
  expect(view!.root.findByProps({ id: "mfaDisablePassword-error" }).props.children).toBe("settingsMfa.passwordRequired");
  expect(view!.root.findByProps({ id: "mfaDisableCode-error" }).props.children).toBe("settingsMfa.disableCodeRequired");
});
