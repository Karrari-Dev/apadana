import { createElement, useSyncExternalStore } from "react";
import { act, create, type ReactTestRenderer } from "react-test-renderer";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const browser = vi.hoisted(() => ({
  location: { pathname: "/custom/users/", search: "", hash: "" },
  listeners: new Set<() => void>(),
  replace: vi.fn(),
}));

vi.mock("next/navigation", () => ({
  useSearchParams: () => new URLSearchParams(useSyncExternalStore(
    (onChange) => { browser.listeners.add(onChange); return () => { browser.listeners.delete(onChange); }; },
    () => browser.location.search,
  )),
}));

import { useGoUsersFilters } from "./use-go-users-filters";

let view: ReactTestRenderer;
let state: ReturnType<typeof useGoUsersFilters>;

function FilterProbe({ admin }: { admin: boolean }) {
  state = useGoUsersFilters(admin);
  return null;
}

function navigate(search: string) {
  browser.location.search = search;
  browser.listeners.forEach((onChange) => onChange());
}

beforeEach(() => {
  vi.useFakeTimers();
  vi.stubGlobal("IS_REACT_ACT_ENVIRONMENT", true);
  browser.replace.mockReset().mockImplementation((_state: unknown, _title: string, value: string) => {
    const url = new URL(value, "https://panel.invalid");
    navigate(url.search);
  });
  vi.stubGlobal("window", { location: browser.location, history: { replaceState: browser.replace } });
});

afterEach(async () => {
  await act(async () => view.unmount());
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("Go Users route filter controller", () => {
  it("keeps the prefixed path and resets pagination only when filtering", async () => {
    navigate("?owner=all&status=disabled&page=3");
    await act(async () => { view = create(createElement(FilterProbe, { admin: true })); });
    expect(state.filters.page).toBe(3);
    await act(async () => state.patch({ protocol: "wireguard" }));
    expect(browser.replace).toHaveBeenLastCalledWith(null, "", "/custom/users/?status=disabled&protocol=wireguard&owner=all");
    expect(state.filters.page).toBe(1);
    await act(async () => state.patch({ page: 2 }));
    expect(state.filters.page).toBe(2);
    expect(state.filters.owner).toBe("all");
  });

  it("does not overwrite restored filters with an earlier pending search", async () => {
    navigate("?username=alice&page=4");
    await act(async () => { view = create(createElement(FilterProbe, { admin: false })); });
    await act(async () => state.setSearch("pending"));
    await act(async () => navigate("?username=bob&owner=all&page=2"));
    await act(async () => vi.advanceTimersByTime(310));
    expect(state.filters).toMatchObject({ username: "bob", owner: "mine", page: 2 });
    expect(state.search).toBe("bob");
    expect(browser.replace).not.toHaveBeenCalled();
  });

  it("merges debounced search with a freshly changed filter", async () => {
    navigate("?owner=98&page=2");
    await act(async () => { view = create(createElement(FilterProbe, { admin: true })); });
    await act(async () => state.setSearch("Alice"));
    await act(async () => state.patch({ status: "active" }));
    await act(async () => vi.advanceTimersByTime(310));
    expect(state.filters).toMatchObject({ page: 1, username: "Alice", status: "active", owner: "98" });
  });
});
