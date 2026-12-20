
import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { PanelSslSettingsRead, SslBindingRead } from "@/types/api";
import { ApiError } from "@/lib/api/client";

const api = vi.hoisted(() => ({ ssl: vi.fn(), issueSsl: vi.fn() }));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), info: vi.fn() }));
const labels = vi.hoisted(() => ({ t: (key: string) => key }));
vi.mock("@/lib/api/endpoints", () => ({ settingsApi: api }));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => ({ permissions: ["settings.write"] }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => labels }));
vi.mock("sonner", () => ({ toast }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div", CardHeader: "header", CardTitle: "h2", CardDescription: "p" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/badge", () => ({ Badge: "span" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DropdownSelect: "select" }));
vi.mock("@/components/enterprise/error-state", () => ({ ErrorState: "output" }));
vi.mock("@/components/ui/alert-dialog", () => ({
  AlertDialog: () => null, AlertDialogAction: "button", AlertDialogCancel: "button", AlertDialogContent: "div",
  AlertDialogDescription: "p", AlertDialogFooter: "footer", AlertDialogHeader: "header", AlertDialogTitle: "h2",
}));
import { SettingsSslPanel } from "./settings-ssl-panel";

const empty: PanelSslSettingsRead = { acme_email: "", host_available: true, bindings: [], surfaces: [], targets: [] };
let view: ReactTestRenderer | undefined;
let assign: ReturnType<typeof vi.fn>;
function binding(override: Partial<SslBindingRead> = {}): SslBindingRead {
  return { id: 1, surface: "panel", hostname: "panel.example.com", mode: "auto", status: "active",
    expires_at: null, last_error: "", issuer: "fixture", public_url: "https://panel.example.com:3000/ops",
    locked: true, reseller_id: 0, is_primary: true, ...override };
}
async function mount(current: string) {
  const location = new URL(current);
  assign = vi.fn();
  vi.stubGlobal("window", { location: { href: location.href, protocol: location.protocol, hostname: location.hostname, pathname: location.pathname, origin: location.origin, assign }, setTimeout: globalThis.setTimeout, clearTimeout: globalThis.clearTimeout });
  await act(async () => { view = create(createElement(SettingsSslPanel)); });
}
function applyButton() {
  const matches = view!.root.findAll((item) => item.type === "button" && item.props.children === "settingsSsl.apply");
  expect(matches).toHaveLength(1); return matches[0];
}
async function issue(next: SslBindingRead) {
  api.issueSsl.mockResolvedValue({ ...empty, bindings: [next], surfaces: [next] });
  const input = view!.root.findAll((item) => item.type === "input" && item.props.id === "sslHostname")[0];
  await act(async () => { input.props.onChange({ target: { value: next.hostname } }); });
  expect(applyButton().props.disabled).not.toBe(true);
  await act(async () => { applyButton().props.onClick(); });
}
beforeEach(() => {
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true); vi.resetAllMocks(); vi.useFakeTimers();
  api.ssl.mockResolvedValue(empty);
});
afterEach(async () => {
  if (view) await act(async () => view!.unmount());
  view = undefined; vi.clearAllTimers(); vi.useRealTimers(); vi.unstubAllGlobals();
});

describe("C15-F02 panel lock origin transition", () => {
  it("moves same-host HTTP to the locked HTTPS origin after the existing delay", async () => {
    await mount("http://panel.example.com:3000/ops/settings"); await issue(binding());
    expect(assign).not.toHaveBeenCalled();
    await act(async () => { await vi.advanceTimersByTimeAsync(2499); });
    expect(assign).not.toHaveBeenCalled();
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(assign).toHaveBeenCalledExactlyOnceWith("https://panel.example.com:3000/ops");
  });
  it("keeps the existing different-host transition", async () => {
    await mount("http://192.0.2.1:3000/ops/settings"); await issue(binding());
    await act(async () => { await vi.advanceTimersByTimeAsync(2500); });
    expect(assign).toHaveBeenCalledExactlyOnceWith("https://panel.example.com:3000/ops");
  });
  it("does not redirect an already-correct origin merely because its pathname differs", async () => {
    await mount("https://panel.example.com:3000/ops/settings"); await issue(binding());
    await act(async () => { await vi.advanceTimersByTimeAsync(2500); }); expect(assign).not.toHaveBeenCalled();
  });
  for (const guard of [{ surface: "subscription" }, { reseller_id: 7 }, { locked: false }, { public_url: "" }]) {
    it(`keeps the existing redirect guard ${JSON.stringify(guard)}`, async () => {
      await mount("http://panel.example.com:3000/ops/settings"); await issue(binding(guard));
      await act(async () => { await vi.advanceTimersByTimeAsync(2500); }); expect(assign).not.toHaveBeenCalled();
    });
  }
  it("does not navigate when issuance fails", async () => {
    await mount("http://panel.example.com:3000/ops/settings");
    api.issueSsl.mockRejectedValue(new ApiError("private issue failure", 400));
    const input = view!.root.findAll((item) => item.type === "input" && item.props.id === "sslHostname")[0];
    await act(async () => { input.props.onChange({ target: { value: "panel.example.com" } }); });
    await act(async () => { applyButton().props.onClick(); });
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    expect(toast.error).toHaveBeenCalledWith("private issue failure"); expect(assign).not.toHaveBeenCalled();
  });
  it("keeps apply disabled until the actual initial read completes", async () => {
    let release!: (value: PanelSslSettingsRead) => void;
    api.ssl.mockImplementation(() => new Promise<PanelSslSettingsRead>((resolve) => { release = resolve; }));
    await mount("http://panel.example.com:3000/ops/settings");
    expect(applyButton().props.disabled).toBe(true);
    await act(async () => { release(empty); }); expect(applyButton().props.disabled).not.toBe(true);
    expect(assign).not.toHaveBeenCalled();
  });
});

describe("manual SSL server paths", () => {
  function field(id: string) {
    return view!.root.find((item) => item.type === "input" && item.props.id === id);
  }

  async function change(id: string, value: string) {
    await act(async () => { field(id).props.onChange({ target: { value } }); });
  }

  async function chooseManual() {
    await act(async () => {
      view!.root.findAllByType("select").find((select) => select.props.value === "auto")!.props.onValueChange("manual");
    });
  }

  it("only requests absolute server paths, not certificate or key contents", async () => {
    await mount("http://panel.example.com:3000/ops/settings");
    await chooseManual();
    expect(view!.root.findAllByType("textarea")).toHaveLength(0);
    expect(view!.root.findAll((item) => item.type === "input" && item.props.type === "file")).toHaveLength(0);
    expect(field("sslCertPath").props.placeholder).toBe("/root/cert.crt");
    expect(field("sslKeyPath").props.placeholder).toBe("/root/private.key");

    await change("sslCertPath", " /root/cert.crt ");
    await change("sslKeyPath", "/root/private.key");
    await issue(binding({ mode: "manual", locked: false }));
    const payload = api.issueSsl.mock.calls[0][0];
    expect(payload).toEqual(expect.objectContaining({
      mode: "manual",
      certificate_path: "/root/cert.crt",
      private_key_path: "/root/private.key",
    }));
    expect(payload).not.toHaveProperty("certificate_pem");
    expect(payload).not.toHaveProperty("private_key_pem");
  });

  it.each(["", "cert.crt", "/"])("does not submit an invalid certificate path (%s)", async (certificatePath) => {
    await mount("http://panel.example.com:3000/ops/settings");
    await chooseManual();
    await change("sslCertPath", certificatePath);
    await change("sslKeyPath", "/root/private.key");
    await issue(binding({ mode: "manual" }));
    expect(api.issueSsl).not.toHaveBeenCalled();
    expect(view!.root.findByProps({ id: "sslCertPath-error" }).props.children).toBe("settingsSsl.validation.certificatePath");
    expect(view!.root.findAllByProps({ id: "sslKeyPath-error" })).toHaveLength(0);
  });

  it("omits manual data from an automatic request", async () => {
    await mount("http://panel.example.com:3000/ops/settings");
    expect(view!.root.findAll((item) => item.type === "input" && item.props.id === "sslKeyPath")).toHaveLength(0);
    await issue(binding({ locked: false }));
    const payload = api.issueSsl.mock.calls[0][0];
    expect(payload.mode).toBe("auto");
    expect(payload).not.toHaveProperty("certificate_path");
    expect(payload).not.toHaveProperty("private_key_path");
  });
});

describe("automatic certificate activity", () => {
  it("waits while pending and announces failure with its current stage and a localized reason", async () => {
    await mount("http://panel.example.com:3000/ops/settings");
    const pending = { ...binding({ status: "pending", locked: false, public_url: "" }), issue_stage: "dns" };
    await issue(pending);
    expect(toast.success).not.toHaveBeenCalled();
    expect(JSON.stringify(view!.toJSON())).toContain("settingsSsl.progress.stage.dns");
    const failed = { ...pending, status: "error", issue_error: "dns_lookup", last_error: "Raw details must not render" };
    api.ssl.mockResolvedValue({ ...empty, bindings: [failed], surfaces: [failed] });
    await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
    const output = JSON.stringify(view!.toJSON());
    expect(output).toContain("settingsSsl.progress.reason.dns_lookup");
    expect(output).not.toContain("Raw details must not render");
    expect(toast.success).not.toHaveBeenCalled();
    expect(assign).not.toHaveBeenCalled();
  });
});

it("polls until an automatic certificate really becomes active before navigating", async () => {
  await mount("http://panel.example.com:3000/ops/settings");
  const pending = { ...binding({ status: "pending", locked: false, public_url: "" }), issue_stage: "acme" };
  api.ssl.mockResolvedValue({ ...empty, bindings: [pending], surfaces: [pending] });
  await issue(pending);
  await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
  expect(toast.success).not.toHaveBeenCalled();
  expect(assign).not.toHaveBeenCalled();
  const active = binding();
  api.ssl.mockResolvedValue({ ...empty, bindings: [active], surfaces: [active] });
  await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
  expect(toast.success).toHaveBeenCalledTimes(1);
  expect(assign).not.toHaveBeenCalled();
  await act(async () => { await vi.advanceTimersByTimeAsync(2500); });
  expect(assign).toHaveBeenCalledExactlyOnceWith("https://panel.example.com:3000/ops");
});

describe("HTTP to HTTPS auto-SSL transition", () => {
  it("probes HTTPS with custom port and path prefix and redirects when HTTP polling breaks on TLS activation", async () => {
    const fetchMock = vi.fn().mockResolvedValue({ type: "opaque", status: 0, ok: false });
    vi.stubGlobal("fetch", fetchMock);
    await mount("http://198.51.100.10:3636/admin/settings/");
    const target = { surface: "panel", reseller_id: 0, listen_port: 3636 };
    const pending = { ...binding({ status: "pending", locked: false, public_url: "" }), issue_stage: "activate" };
    api.issueSsl.mockResolvedValue({ ...empty, targets: [target], bindings: [pending], surfaces: [pending] });
    const input = view!.root.findAll((item) => item.type === "input" && item.props.id === "sslHostname")[0];
    await act(async () => { input.props.onChange({ target: { value: pending.hostname } }); });
    await act(async () => { applyButton().props.onClick(); });

    api.ssl.mockRejectedValue(new ApiError("network error", 0));
    await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
    expect(fetchMock).toHaveBeenCalledWith(
      "https://panel.example.com:3636/api/v1/settings/panel/public",
      expect.objectContaining({ cache: "no-store", mode: "no-cors" }),
    );
    expect(toast.success).toHaveBeenCalledTimes(1);
    expect(toast.info).toHaveBeenCalledWith("settingsSsl.toasts.redirecting");
    expect(JSON.stringify(view!.toJSON())).not.toContain("settingsSsl.progress.connectionLost");
    await act(async () => { await vi.advanceTimersByTimeAsync(2500); });
    expect(assign).toHaveBeenCalledExactlyOnceWith("https://panel.example.com:3636/admin/login/");
  });

  it("shows connectionLost with prefixed HTTPS verification link when HTTPS probe also fails", async () => {
    const fetchMock = vi.fn().mockRejectedValue(new TypeError("tls not ready"));
    vi.stubGlobal("fetch", fetchMock);
    await mount("http://198.51.100.10:3636/admin/settings/");
    const target = { surface: "panel", reseller_id: 0, listen_port: 3636 };
    const pending = { ...binding({ status: "pending", locked: false, public_url: "" }), issue_stage: "acme" };
    api.issueSsl.mockResolvedValue({ ...empty, targets: [target], bindings: [pending], surfaces: [pending] });
    const input = view!.root.findAll((item) => item.type === "input" && item.props.id === "sslHostname")[0];
    await act(async () => { input.props.onChange({ target: { value: pending.hostname } }); });
    await act(async () => { applyButton().props.onClick(); });

    api.ssl.mockRejectedValue(new ApiError("network error", 0));
    await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
    await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
    const rendered = JSON.stringify(view!.toJSON());
    expect(rendered).toContain("settingsSsl.progress.connectionLost");
    expect(rendered).toContain("https://panel.example.com:3636/admin/login/");
    expect(assign).not.toHaveBeenCalled();
  });
});
