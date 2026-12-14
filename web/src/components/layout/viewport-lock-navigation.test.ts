import { createElement } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { BROWSER_ZOOM_ATTR, DESKTOP_SITE_ATTR, resetDesktopBaselineScale } from "@/lib/app-viewport";

const navigation = vi.hoisted(() => ({ pathname: "/dashboard" }));
vi.mock("next/navigation", () => ({ usePathname: () => navigation.pathname }));
import { ViewportLock } from "./viewport-lock";

type Listener = () => void;
function eventBoundary() {
  const listeners = new Map<string, Set<Listener>>();
  return {
    addEventListener(name: string, listener: Listener) {
      if (!listeners.has(name)) listeners.set(name, new Set());
      listeners.get(name)!.add(listener);
    },
    removeEventListener(name: string, listener: Listener) { listeners.get(name)?.delete(listener); },
    dispatch(name: string) { for (const listener of [...(listeners.get(name) ?? [])]) listener(); },
    count() { return [...listeners.values()].reduce((sum, group) => sum + group.size, 0); },
  };
}
const fitted = { height: 1800, width: 980, offsetTop: 0, offsetLeft: 0, scale: 0.4 };
const pinched = { height: 1200, width: 650, offsetTop: 20, offsetLeft: 10, scale: 0.6 };
let view: ReactTestRenderer | undefined;
let attributes: Map<string, string>;
let css: Map<string, string>;
let frames: Map<number, FrameRequestCallback>;
let windowEvents: ReturnType<typeof eventBoundary>;
let cameraEvents: ReturnType<typeof eventBoundary>;
let camera: typeof fitted & ReturnType<typeof eventBoundary>;
let browser: {
  innerWidth: number; innerHeight: number; visualViewport: typeof camera;
  screen: { width: number; height: number }; history: { scrollRestoration: string };
} & ReturnType<typeof eventBoundary>;
async function mount() {
  await act(async () => { view = create(createElement(ViewportLock)); });
}
async function navigate(pathname: string) {
  navigation.pathname = pathname;
  await act(async () => { view!.update(createElement(ViewportLock)); });
}
async function setCamera(next: typeof fitted, event = "resize") {
  Object.assign(camera, next);
  await act(async () => { cameraEvents.dispatch(event); });
}
async function flushFrames() {
  for (let n = 0; n < 3 && frames.size; n++) {
    const pending = [...frames.entries()];
    frames.clear();
    await act(async () => { for (const [, callback] of pending) callback(0); });
  }
  expect(frames.size).toBe(0);
}
function expectDesktopCameraUnfixed() {
  expect(attributes.get(DESKTOP_SITE_ATTR)).toBe("1");
  expect(attributes.get(BROWSER_ZOOM_ATTR)).toBe("1");
  expect(css.get("--app-width")).toBe("980px");
}
beforeEach(() => {
  (globalThis as typeof globalThis & { IS_REACT_ACT_ENVIRONMENT: boolean }).IS_REACT_ACT_ENVIRONMENT = true;
  resetDesktopBaselineScale();
  navigation.pathname = "/dashboard";
  attributes = new Map(); css = new Map(); frames = new Map();
  windowEvents = eventBoundary(); cameraEvents = eventBoundary();
  camera = { ...fitted, ...cameraEvents };
  browser = {
    innerWidth: 980, innerHeight: 1800, visualViewport: camera,
    screen: { width: 390, height: 844 }, history: { scrollRestoration: "auto" },
    ...windowEvents,
  };
  vi.stubGlobal("window", browser);
  vi.stubGlobal("document", { documentElement: {
    style: { setProperty: (name: string, value: string) => { css.set(name, value); } },
    setAttribute: (name: string, value: string) => { attributes.set(name, value); },
    removeAttribute: (name: string) => { attributes.delete(name); },
  } });
  let nextFrame = 0;
  vi.stubGlobal("requestAnimationFrame", (callback: FrameRequestCallback) => {
    const id = ++nextFrame; frames.set(id, callback); return id;
  });
  vi.stubGlobal("cancelAnimationFrame", (id: number) => { frames.delete(id); });
});
afterEach(async () => {
  if (view) await act(async () => { view!.unmount(); });
  view = undefined;
  expect(windowEvents.count()).toBe(0);
  expect(cameraEvents.count()).toBe(0);
  expect(frames.size).toBe(0);
  resetDesktopBaselineScale();
  vi.unstubAllGlobals();
});

describe("C19-F04 viewport handler across navigation", () => {
  it("preserves the desktop camera's fitted baseline while navigating under the same pinch", async () => {
    await mount();
    expect(attributes.get(BROWSER_ZOOM_ATTR)).toBeUndefined();
    await setCamera(pinched);
    expectDesktopCameraUnfixed();
    const height = css.get("--app-height");
    await navigate("/logs");
    expectDesktopCameraUnfixed();
    expect(css.get("--app-height")).toBe(height);
    await act(async () => { cameraEvents.dispatch("scroll"); windowEvents.dispatch("resize"); });
    expectDesktopCameraUnfixed();
    expect(windowEvents.count()).toBe(3);
    expect(cameraEvents.count()).toBe(2);
  });
  it("keeps an unchanged fitted desktop camera locked after navigation", async () => {
    await mount(); await navigate("/users");
    expect(attributes.get(DESKTOP_SITE_ATTR)).toBe("1");
    expect(attributes.get(BROWSER_ZOOM_ATTR)).toBeUndefined();
    expect(css.get("--app-width")).toBe("980px");
  });
  it("still relocks when the camera actually returns to the fitted view", async () => {
    await mount(); await setCamera(pinched); await navigate("/logs");
    await setCamera(fitted); await flushFrames();
    expect(attributes.get(DESKTOP_SITE_ATTR)).toBe("1");
    expect(attributes.get(BROWSER_ZOOM_ATTR)).toBeUndefined();
    expect(css.get("--app-width")).toBe("980px");
  });
  it("retains ordinary mobile pinch handling across navigation", async () => {
    browser.innerWidth = 390; browser.innerHeight = 800;
    Object.assign(camera, { height: 650, width: 390, offsetTop: 0, offsetLeft: 0, scale: 1 });
    await mount();
    await setCamera({ height: 325, width: 195, offsetTop: 20, offsetLeft: 10, scale: 2 });
    await navigate("/logs");
    expect(attributes.get(DESKTOP_SITE_ATTR)).toBeUndefined();
    expect(attributes.get(BROWSER_ZOOM_ATTR)).toBe("1");
    expect(css.get("--app-width")).toBe("390px");
  });
  it("retains baseline initialization on a real component unmount and new mount", async () => {
    await mount();
    await act(async () => { view!.unmount(); }); view = undefined;
    Object.assign(camera, pinched);
    navigation.pathname = "/logs";
    await mount();
    expect(attributes.get(DESKTOP_SITE_ATTR)).toBe("1");
    expect(attributes.get(BROWSER_ZOOM_ATTR)).toBeUndefined();
  });
});
