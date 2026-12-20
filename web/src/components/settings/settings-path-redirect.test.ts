import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({ data: { path_prefix: "", ui_port: 3636, server_address: "" } }));
const io = vi.hoisted(() => ({
  updatePath: vi.fn(),
  updatePort: vi.fn(),
  updateAddress: vi.fn(),
  updateLocale: vi.fn(),
  updateDisplay: vi.fn(),
  fetch: vi.fn(),
  logout: vi.fn(),
  replace: vi.fn(),
  assign: vi.fn(),
  setPrefix: vi.fn(),
  setLocale: vi.fn(),
  t: (key: string) => key,
}));
vi.mock("@/hooks/use-panel-settings", () => ({ usePanelSettings: () => ({ data: state.data, isLoading: false }) }));
vi.mock("@/components/providers/panel-prefix-provider", () => ({
  usePanelPrefix: () => ({ setPrefix: io.setPrefix }),
}));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => ({ permissions: ["settings.write"] }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ locale: "en", setLocale: io.setLocale, t: io.t }) }));
vi.mock("@/components/providers/display-time-provider", () => ({ useDisplayTime: () => ({ calendar: "gregorian", timezone: "utc", locale: "en" }) }));
vi.mock("@/lib/api/client", () => ({ ApiError: class ApiError extends Error { status = 400; } }));
vi.mock("@/lib/api/endpoints", () => ({
  settingsApi: {
    updatePanelPort: io.updatePort,
    updatePanelPath: io.updatePath,
    updateServerAddress: io.updateAddress,
    updateDefaultLocale: io.updateLocale,
    updateDisplayTime: io.updateDisplay,
  },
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

async function mount(pathname: string, prefix: string) {
  state.data = { path_prefix: prefix, ui_port: 3636, server_address: "" };
  const current = new URL(`http://198.51.100.10:3636${pathname}`);
  const loc = {
    protocol: current.protocol,
    hostname: current.hostname,
    port: current.port,
    origin: current.origin,
    pathname: current.pathname,
    href: current.href,
    replace: io.replace,
    assign: io.assign,
  };
  io.setPrefix.mockImplementation((next: string) => {
    if (next && loc.pathname === "/settings/") {
      loc.pathname = `/${next}/settings/`;
    }
  });
  vi.stubGlobal("window", {
    location: loc,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    localStorage: { getItem: () => null, setItem: vi.fn(), removeItem: vi.fn() },
  });
  await act(async () => {
    view = create(createElement(QueryClientProvider, { client }, createElement(SettingsGeneralPanel)));
  });
}

async function setPathInput(value: string) {
  const input = view!.root.findByProps({ id: "pathPrefix" });
  await act(async () => {
    await input.props.onChange({ type: "change", target: { name: input.props.name, value } });
  });
}

async function submitForm() {
  const form = view!.root.findByType("form");
  await act(async () => {
    await form.props.onSubmit({ preventDefault() {} });
  });
}

beforeEach(() => {
  vi.resetAllMocks();
  vi.useFakeTimers();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  vi.stubGlobal("fetch", io.fetch);
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity } } });
});

afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  await client.cancelQueries();
  client.clear();
  vi.clearAllTimers();
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("panel path normalization and redirect", () => {
  it("normalizes uppercase and slashes, saves lowercase, and redirects from empty path", async () => {
    await mount("/settings/", "");
    io.updatePath.mockResolvedValue({ path_prefix: "panel" });
    io.fetch.mockResolvedValue(
      new Response('<!doctype html><html><script>window.__APADANA_PUBLIC_PREFIX__="panel"</script></html>', {
        status: 200,
        headers: { "content-type": "text/html" },
      }),
    );
    await setPathInput(" /Panel/ ");
    const preview = view!.root
      .findAllByType("p")
      .find((node) => node.props.className === "break-all font-mono text-xs text-foreground/80");
    expect(preview?.children.join("")).toBe("http://198.51.100.10:3636/panel/login/");

    const form = view!.root.findByType("form");
    await act(async () => {
      const done = form.props.onSubmit({ preventDefault() {} });
      await vi.advanceTimersByTimeAsync(250);
      await done;
    });
    expect(io.updatePath).toHaveBeenCalledWith({ path_prefix: "panel" }, 12_000);
    expect(io.assign).toHaveBeenCalledExactlyOnceWith("http://198.51.100.10:3636/panel/settings/");
  });

  it("redirects cleanly when clearing an existing panel path back to root", async () => {
    await mount("/admin/settings/", "admin");
    io.updatePath.mockResolvedValue({ path_prefix: "" });
    io.fetch.mockResolvedValue(
      new Response("<!doctype html><html><body>settings</body></html>", {
        status: 200,
        headers: { "content-type": "text/html" },
      }),
    );
    await setPathInput("");
    const form = view!.root.findByType("form");
    await act(async () => {
      const done = form.props.onSubmit({ preventDefault() {} });
      await vi.advanceTimersByTimeAsync(250);
      await done;
    });
    expect(io.updatePath).toHaveBeenCalledWith({ path_prefix: "" }, 12_000);
    expect(io.assign).toHaveBeenCalledExactlyOnceWith("http://198.51.100.10:3636/settings/");
  });

  it.each(["logs", "resellers", "api-docs", "api-keys"])("rejects backend-reserved panel path %s", async (reserved) => {
    await mount("/settings/", "");
    await setPathInput(reserved);
    await submitForm();
    expect(io.updatePath).not.toHaveBeenCalled();
  });
});
