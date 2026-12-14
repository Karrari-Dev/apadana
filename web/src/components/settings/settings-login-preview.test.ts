
import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({ data: { path_prefix: "admin", ui_port: 8443, server_address: "" } }));
const io = vi.hoisted(() => ({
  update: vi.fn(), restart: vi.fn(), fetch: vi.fn(), logout: vi.fn(),
  replace: vi.fn(), assign: vi.fn(), setPrefix: vi.fn(),
  setLocale: vi.fn(), t: (key: string) => key,
}));
vi.mock("@/hooks/use-panel-settings", () => ({ usePanelSettings: () => ({ data: state.data, isLoading: false }) }));
vi.mock("@/components/providers/panel-prefix-provider", () => {
  const router = { replace: io.replace };
  return { usePanelPrefix: () => ({ setPrefix: io.setPrefix }), usePanelRouter: () => router };
});
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => ({ permissions: ["settings.write"] }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ locale: "en", setLocale: io.setLocale, t: io.t }) }));
vi.mock("@/components/providers/display-time-provider", () => ({ useDisplayTime: () => ({ calendar: "gregorian", timezone: "utc", locale: "en" }) }));
vi.mock("@/lib/api/client", () => ({ ApiError: class ApiError extends Error {} }));
vi.mock("@/lib/api/endpoints", () => ({
  settingsApi: {
    updatePanelPort: io.update, updatePanelPath: io.update, updateServerAddress: io.update,
    updateDefaultLocale: io.update, updateDisplayTime: io.update,
  },
  systemApi: { restartService: io.restart },
}));
vi.mock("@/lib/auth/session", () => ({ panelAuth: { logout: io.logout } }));
vi.mock("sonner", () => ({ toast: { success: vi.fn(), error: vi.fn() } }));
vi.mock("@/components/ui/button", () => ({ Button: "button" }));
vi.mock("@/components/ui/card", () => ({ Card: "section", CardContent: "div", CardHeader: "header", CardTitle: "h2", CardDescription: "p" }));
vi.mock("@/components/ui/input", () => ({ Input: "input" }));
vi.mock("@/components/ui/label", () => ({ Label: "label" }));
vi.mock("@/components/ui/dropdown-select", () => ({ DropdownSelect: "select" }));
vi.mock("@/components/ui/separator", () => ({ Separator: "hr" }));
import { SettingsGeneralPanel } from "@/components/settings/settings-general-panel";

let view: ReactTestRenderer | undefined;
let client: QueryClient;
function previewText() {
  const paragraphs = view!.root.findAllByType("p").filter(node => node.props.className === "break-all font-mono text-xs text-foreground/80");
  expect(paragraphs).toHaveLength(1);
  return paragraphs[0].children.join("");
}
async function mount(protocol: "http:" | "https:", targetPort: number, prefix: string) {
  state.data = { path_prefix: prefix, ui_port: targetPort, server_address: "" };
  const current = new URL(`${protocol}//panel.invalid:3000/admin/settings/`);
  vi.stubGlobal("window", {
    location: { protocol, hostname: current.hostname, port: current.port, origin: current.origin,
      pathname: current.pathname, href: current.href, replace: io.replace, assign: io.assign },
    setTimeout, clearTimeout, setInterval, clearInterval,
    localStorage: { getItem: () => null, setItem: vi.fn(), removeItem: vi.fn() },
  });
  await act(async () => { view = create(createElement(QueryClientProvider, { client }, createElement(SettingsGeneralPanel))); });
}
async function change(id: string, value: string) {
  const input = view!.root.findByProps({ id });
  await act(async () => {
    await input.props.onChange({ type: "change", target: { name: input.props.name, value } });
  });
}
function assertNoApply() {
  expect(io.update).not.toHaveBeenCalled(); expect(io.restart).not.toHaveBeenCalled();
  expect(io.fetch).not.toHaveBeenCalled(); expect(io.logout).not.toHaveBeenCalled();
  expect(io.replace).not.toHaveBeenCalled(); expect(io.assign).not.toHaveBeenCalled();
}
beforeEach(() => {
  vi.resetAllMocks(); vi.useFakeTimers();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("fetch", io.fetch);
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); }); view = undefined;
  await client.cancelQueries(); client.clear();
  vi.clearAllTimers(); vi.useRealTimers(); vi.unstubAllGlobals();
});

describe("PLAN_P4_KC04_regression rendered login preview", () => {
  const cases = [
    ["http:", 8443, "admin", "http://panel.invalid:8443/admin/login/"],
    ["https:", 8443, "admin", "https://panel.invalid:8443/admin/login/"],
    ["http:", 80, "", "http://panel.invalid/login/"],
    ["https:", 443, "", "https://panel.invalid/login/"],
    ["https:", 80, " /ops/// ", "https://panel.invalid:80/ops/login/"],
    ["http:", 443, " /ops/// ", "http://panel.invalid:443/ops/login/"],
  ] as const;
  it.each(cases)("uses current %s and target port %s with prefix=%s", async (protocol, port, prefix, expected) => {
    await mount(protocol, port, prefix);
    expect(previewText()).toBe(expected);
    assertNoApply();
  });
  it("updates the rendered URL when actual registered form inputs change", async () => {
    await mount("https:", 8443, "admin");
    expect(previewText()).toBe("https://panel.invalid:8443/admin/login/");
    await change("panelPort", "9443");
    expect(previewText()).toBe("https://panel.invalid:9443/admin/login/");
    await change("pathPrefix", " /changed/// ");
    expect(previewText()).toBe("https://panel.invalid:9443/changed/login/");
    assertNoApply();
  });
});
