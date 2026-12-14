import { createElement } from "react";
import { act, create, type ReactTestRenderer, type ReactTestInstance } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { TelegramSettings } from "@/types/api";

const api = vi.hoisted(() => ({
  telegram: vi.fn(),
  updateTelegram: vi.fn(),
  testTelegram: vi.fn(),
}));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock("@/lib/api/endpoints", () => ({ settingsApi: api }));
vi.mock("sonner", () => ({ toast }));
vi.mock("@/components/providers/i18n-provider", () => ({
  useI18n: () => ({ t: (key: string) => key }),
}));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({
  Card: "section", CardContent: "div", CardHeader: "header", CardTitle: "h2",
}));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DropdownSelect: "select" }));
vi.mock("@/components/ui/switch", () => ({ Switch: "switch" }));
import { SettingsTelegramPanel } from "./settings-telegram-panel";

const saved: TelegramSettings = {
  enabled: true, chat_id: "-1001234567890", notify_node_offline: false,
  notify_user_expired: false, notify_login: false, notify_system: true,
  backup_enabled: true, backup_interval_minutes: 360,
  backup_next_run_hint: "", configured: true, token_hint: "fixture",
};
const payload = {
  enabled: saved.enabled, chat_id: saved.chat_id,
  notify_node_offline: saved.notify_node_offline, notify_user_expired: saved.notify_user_expired,
  notify_login: saved.notify_login, notify_system: saved.notify_system,
  backup_enabled: saved.backup_enabled, backup_interval_minutes: saved.backup_interval_minutes,
};
let view: ReactTestRenderer | undefined;
let stored: typeof payload;
const buttons = (label: string) =>
  view!.root.findAll((node) => node.type === "button" && node.props.children === label);
const click = async (node: ReactTestInstance) => {
  expect(node.props.disabled).not.toBe(true);
  await act(async () => { node.props.onClick(); });
};
async function mount() {
  await act(async () => { view = create(createElement(SettingsTelegramPanel)); });
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.resetAllMocks();
  stored = { ...payload };
  api.telegram.mockResolvedValue({ ...saved });
  api.updateTelegram.mockImplementation(async (patch) => {
    stored = { ...stored, ...JSON.parse(JSON.stringify(patch)) };
    return { ...saved, ...patch };
  });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  expect(api.testTelegram).not.toHaveBeenCalled();
});

describe("Telegram settings read failure", () => {
  it("shows an explicit load error instead of silently displaying defaults", async () => {
    api.telegram.mockRejectedValue(new Error("fixture GET failed"));
    await mount();
    const errors = view!.root.findAll((node) => node.props.role === "alert");
    expect(errors).toHaveLength(1);
    expect(errors[0].children).toContain("settingsTelegram.loadFailed");
    expect(buttons("common.retry")).toHaveLength(1);
  });
  it("cannot overwrite existing persisted settings after a rejected GET", async () => {
    api.telegram.mockRejectedValue(new Error("fixture GET failed"));
    await mount();
    for (const save of buttons("settingsTelegram.save")) {
      if (!save.props.disabled) await click(save);
    }
    expect(api.updateTelegram).not.toHaveBeenCalled();
    expect(stored).toEqual(payload);
    expect(buttons("settingsTelegram.save")).toHaveLength(0);
  });
  it("keeps failed retries closed, then saves the recovered settings", async () => {
    api.telegram.mockRejectedValueOnce(new Error("first GET"))
      .mockRejectedValueOnce(new Error("second GET"))
      .mockResolvedValue({ ...saved });
    await mount();
    expect(buttons("common.retry")).toHaveLength(1);
    await click(buttons("common.retry")[0]);
    expect(api.telegram).toHaveBeenCalledTimes(2);
    expect(buttons("settingsTelegram.save")).toHaveLength(0);
    await click(buttons("common.retry")[0]);
    expect(api.telegram).toHaveBeenCalledTimes(3);
    expect(view!.root.findByProps({ id: "chatId" }).props.value).toBe(saved.chat_id);
    await click(buttons("settingsTelegram.save")[0]);
    expect(stored).toEqual(payload);
    expect(api.updateTelegram).toHaveBeenCalledExactlyOnceWith({ ...payload, bot_token: undefined });
  });
  it("does not expose a writable form while the initial GET is still pending", async () => {
    let resolve!: (value: TelegramSettings) => void;
    api.telegram.mockReturnValue(new Promise<TelegramSettings>((done) => { resolve = done; }));
    await mount();
    expect(buttons("settingsTelegram.save")).toHaveLength(0);
    expect(view!.root.findAllByProps({ id: "chatId" })).toHaveLength(0);
    await act(async () => { resolve({ ...saved }); });
    expect(buttons("settingsTelegram.save")).toHaveLength(1);
  });
  it("saves successful reads unchanged and omits the blank token from the wire payload", async () => {
    await mount();
    await click(buttons("settingsTelegram.save")[0]);
    const patch = api.updateTelegram.mock.calls[0][0];
    expect(JSON.parse(JSON.stringify(patch))).toEqual(payload);
    expect(stored).toEqual(payload);
    expect(toast.success).toHaveBeenCalledWith("settingsTelegram.toasts.saved");
  });
  it("still accepts an explicitly entered replacement token after a successful read", async () => {
    await mount();
    await act(async () => {
      view!.root.findByProps({ id: "botToken" }).props.onChange({ target: { value: "synthetic-token" } });
    });
    await click(buttons("settingsTelegram.save")[0]);
    expect(api.updateTelegram).toHaveBeenCalledExactlyOnceWith({ ...payload, bot_token: "synthetic-token" });
    expect(view!.root.findByProps({ id: "botToken" }).props.value).toBe("");
  });
  it("retains loaded values and the pending token when saving fails", async () => {
    api.updateTelegram.mockRejectedValue(new Error("fixture PATCH failure"));
    await mount();
    await act(async () => {
      view!.root.findByProps({ id: "botToken" }).props.onChange({ target: { value: "synthetic-token" } });
    });
    await click(buttons("settingsTelegram.save")[0]);
    expect(view!.root.findByProps({ id: "botToken" }).props.value).toBe("synthetic-token");
    expect(view!.root.findByProps({ id: "chatId" }).props.value).toBe(saved.chat_id);
    expect(buttons("settingsTelegram.save")[0].props.disabled).toBe(false);
    expect(stored).toEqual(payload);
    expect(toast.error).toHaveBeenCalledWith("settingsTelegram.toasts.saveFailed");
  });
});
