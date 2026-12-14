import fs from "node:fs";
import path from "node:path";
import { runInNewContext } from "node:vm";
import { createElement } from "react";
import { act, create, type ReactTestRenderer, type ReactTestRendererJSON } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const router = vi.hoisted(() => ({ replace: vi.fn() }));
vi.mock("@/components/providers/panel-prefix-provider", () => ({ usePanelRouter: () => router }));
import HomePage from "@/app/page";

const GUARD = "apadana:html-recover-at";
const OUT = "/fixture/web/out";
type PendingNode = { attributes: Record<string, unknown>; text: string };
type Producer = { markup: string; script: string; files: Map<string, string>; subscriptionBefore: string };

function actualProducer(): Producer {
  const source = fs.readFileSync(path.resolve(process.cwd(), "../deploy/panel/postbuild.js"), "utf8");
  const subscriptionBefore = "<html><head></head><body>Subscription fixture</body></html>";
  const files = new Map<string, string>([
    [`${OUT}/index.html`, "<html><head></head><body>Index fixture</body></html>"],
    [`${OUT}/users/index.html`, "<html><head></head><body>Users fixture</body></html>"],
    [`${OUT}/login/index.html`, "<html><head></head><body>Login fixture</body></html>"],
    [`${OUT}/sub/_/index.html`, subscriptionBefore],
    [`${OUT}/_next/static/chunks/fixture.js`, '"APADANA_STATIC_UI_ON";'],
  ]);
  const directory = (name: string) => [...files.keys()].some((file) => file.startsWith(`${name}/`));
  const fakeFs = {
    existsSync: (name: string) => files.has(name) || directory(name),
    readdirSync: (name: string) => [...new Set([...files.keys()]
      .filter((file) => file.startsWith(`${name}/`)).map((file) => file.slice(name.length + 1).split("/")[0]))],
    statSync: (name: string) => ({ isDirectory: () => directory(name) }),
    readFileSync: (name: string) => {
      if (!files.has(name)) throw new Error(`Unexpected virtual read: ${name}`);
      return files.get(name)!;
    },
    writeFileSync: (name: string, value: string) => { files.set(name, value); },
  };
  class ProducerExit extends Error { constructor(readonly code: number) { super(`virtual exit ${code}`); } }
  const context: Record<string, unknown> = {
    __dirname: "/fixture/deploy/panel",
    require: (name: string) => {
      if (name === "fs") return fakeFs;
      if (name === "path") return path.posix;
      if (name === "child_process") return { spawnSync: () => { throw new Error("No subprocess permitted"); } };
      throw new Error(`Unexpected producer import: ${name}`);
    },
    process: { env: { APADANA_STATIC_UI: "1" }, platform: "linux", exit: (code: number) => { throw new ProducerExit(code); } },
    console: { log() {}, error() {} },
  };
  let exit: number | undefined;
  try { runInNewContext(source, context); }
  catch (error) {
    if (!(error instanceof ProducerExit)) throw error;
    exit = error.code;
  }
  expect(exit).toBe(0);
  expect(typeof context.preReactBootScript).toBe("function");
  const markup = (context.preReactBootScript as () => string)();
  expect(markup.startsWith("<script>")).toBe(true);
  expect(markup.endsWith("</script>")).toBe(true);
  expect(files.get(`${OUT}/users/index.html`)).toContain(markup);
  return { markup, script: markup.slice("<script>".length, -"</script>".length), files, subscriptionBefore };
}

function renderedText(node: ReactTestRendererJSON | string): string {
  return typeof node === "string" ? node : (node.children ?? []).map(renderedText).join("");
}
async function actualPendingRoot(): Promise<PendingNode> {
  let view!: ReactTestRenderer;
  await act(async () => { view = create(createElement(HomePage)); });
  const snapshot = view.toJSON();
  await act(async () => { view.unmount(); });
  expect(snapshot).not.toBeNull();
  expect(Array.isArray(snapshot)).toBe(false);
  const root = snapshot as unknown as ReactTestRendererJSON;
  return { attributes: root.props, text: renderedText(root) };
}

function browserRuntime(producer: Producer, initialText: string, pending?: PendingNode, storage = new Map<string, string>()) {
  let pendingNode = pending;
  const body = { innerText: initialText, textContent: initialText, querySelector: (selector: string) => query(selector) };
  function query(selector: string) {
    if (!pendingNode || !selector.startsWith("[") || !selector.endsWith("]")) return null;
    const [name, raw] = selector.slice(1, -1).split("=");
    if (!(name in pendingNode.attributes)) return null;
    if (raw !== undefined && String(pendingNode.attributes[name]) !== raw.replace(/^['"]|['"]$/g, "")) return null;
    return { getAttribute: (key: string) => pendingNode!.attributes[key] ?? null };
  }
  const handlers = new Map<string, Array<(event: { message: string }) => void>>();
  const reload = vi.fn();
  runInNewContext(producer.script, {
    window: { addEventListener: (name: string, callback: (event: { message: string }) => void) => {
      if (!handlers.has(name)) handlers.set(name, []);
      handlers.get(name)!.push(callback);
    } },
    document: { body, readyState: "complete", querySelector: query },
    sessionStorage: { getItem: (key: string) => storage.get(key) ?? null, setItem: (key: string, value: string) => { storage.set(key, value); } },
    location: { reload }, Date, setTimeout, clearTimeout,
  });
  return {
    reload, storage,
    ready(text: string) { pendingNode = undefined; body.innerText = text; body.textContent = text; },
    error(message: string) { for (const callback of handlers.get("error") ?? []) callback({ message }); },
  };
}

let producer: Producer;
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  vi.useFakeTimers(); vi.setSystemTime(new Date("2030-01-01T00:00:00Z"));
  vi.clearAllMocks();
  producer = actualProducer();
});
afterEach(() => { vi.clearAllTimers(); vi.useRealTimers(); });

describe("C21-F05 bounded pre-React boot recovery", () => {
  for (const username of ["LoadingUser", "SuperLoading123"]) {
    it(`does not reload a ready users page containing valid ${username}`, async () => {
      const page = browserRuntime(producer, `Users\n${username}\nActive`);
      await vi.advanceTimersByTimeAsync(5000);
      expect(page.reload).not.toHaveBeenCalled();
      expect(page.storage.has(GUARD)).toBe(false);
    });
  }
  it("does not treat arbitrary ready-page Loading help text as boot state", async () => {
    const page = browserRuntime(producer, "Help\nLoading cache entries is described here.\nReady");
    await vi.advanceTimersByTimeAsync(5000);
    expect(page.reload).not.toHaveBeenCalled();
    expect(page.storage.has(GUARD)).toBe(false);
  });
  for (const username of ["AlphaUser", "loadingUser"]) {
    it(`retains the ready-page ${username} control`, async () => {
      const page = browserRuntime(producer, `Users\n${username}\nActive`);
      await vi.advanceTimersByTimeAsync(5000);
      expect(page.reload).not.toHaveBeenCalled();
    });
  }
  it("keeps real HomePage pending recovery at five seconds with its existing session guard", async () => {
    const pending = await actualPendingRoot();
    const page = browserRuntime(producer, pending.text, pending);
    await vi.advanceTimersByTimeAsync(4999);
    expect(page.reload).not.toHaveBeenCalled();
    expect(page.storage.has(GUARD)).toBe(false);
    await vi.advanceTimersByTimeAsync(1);
    expect(page.reload).toHaveBeenCalledTimes(1);
    expect(page.storage.has(GUARD)).toBe(true);
    page.error("Loading chunk 17 failed");
    expect(page.reload).toHaveBeenCalledTimes(1);
  });
  it("does not recover a completed boot just because its loaded username includes Loading", async () => {
    const pending = await actualPendingRoot();
    const page = browserRuntime(producer, pending.text, pending);
    await vi.advanceTimersByTimeAsync(4000);
    page.ready("Users\nLoadingUser\nActive");
    await vi.advanceTimersByTimeAsync(1000);
    expect(page.reload).not.toHaveBeenCalled();
    expect(page.storage.has(GUARD)).toBe(false);
  });
  it("keeps an existing recovery guard effective for genuine pending boot", async () => {
    const pending = await actualPendingRoot();
    const page = browserRuntime(producer, pending.text, pending, new Map([[GUARD, "existing-recovery"]]));
    await vi.advanceTimersByTimeAsync(5000);
    expect(page.reload).not.toHaveBeenCalled();
    expect(page.storage.get(GUARD)).toBe("existing-recovery");
  });
  it("keeps genuine chunk-error recovery immediate and guarded against a second reload", async () => {
    const page = browserRuntime(producer, "Users\nAlphaUser\nActive");
    page.error("Loading chunk 17 failed");
    expect(page.reload).toHaveBeenCalledTimes(1);
    expect(page.storage.has(GUARD)).toBe(true);
    page.error("ChunkLoadError: Loading chunk 18 failed");
    await vi.advanceTimersByTimeAsync(5000);
    expect(page.reload).toHaveBeenCalledTimes(1);
  });
  it("preserves actual producer admin injection and subscription exclusion", () => {
    expect(producer.files.get(`${OUT}/index.html`)).toContain(producer.markup);
    expect(producer.files.get(`${OUT}/login/index.html`)).toContain(producer.markup);
    expect(producer.files.get(`${OUT}/sub/_/index.html`)).toBe(producer.subscriptionBefore);
  });
});
