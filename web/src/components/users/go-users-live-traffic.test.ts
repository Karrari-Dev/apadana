import { createElement, type ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";

const fixture = vi.hoisted(() => ({
  counts: { "7": 1, "8": 1 } as Record<string, number>,
  countError: false,
  ownerStats: { total: 14, active: 8, online: 3, expired: 2 },
  search: "",
  prefix: "",
  shops: [{ id: 12, username: "ExactShop" }],
  actorRole: "admin",
  queryOptions: new Map<string, Record<string, unknown>>(),
  listArgs: [] as unknown[],
  resellerEnabled: false,
  report: {
    user_id: 7, username: "qa-finite", total_bytes: 4096,
    rx_total_bytes: 1024, tx_total_bytes: 3072,
    by_protocol: [{ protocol: "openvpn", rx_bytes: 1024, tx_bytes: 3072, total_bytes: 4096 }],
  },
  users: [
    { id: 7, username: "qa-finite", max_connections: 2, connection_limit_mode: "strict", is_active: true, node_ids: [1, 2], wireguard_sync: [], tags: [] },
    { id: 8, username: "qa-unlimited", reseller_owner: "ExactShop", max_connections: null, connection_limit_mode: "unlimited", is_active: true, node_ids: [1, 3], wireguard_sync: [], tags: [] },
  ],
}));

vi.mock("next/navigation", () => ({ useSearchParams: () => new URLSearchParams(fixture.search) }));
vi.mock("@tanstack/react-query", () => ({
  useQueryClient: () => ({}),
  useQuery: (options: { queryKey: unknown[]; enabled?: boolean }) => {
    const { queryKey, enabled } = options;
    fixture.queryOptions.set(String(queryKey[0]), options);
    if (queryKey[0] === "go-users") fixture.listArgs = queryKey;
    if (queryKey[0] === "resellers") fixture.resellerEnabled = !!enabled;
    return {
      data: queryKey[0] === "go-users" ? { items: queryKey[1] === "list" ? fixture.users : fixture.users.slice(0, 1), total_count: fixture.users.length } :
        queryKey[0] === "go-users-stats" ? fixture.ownerStats :
        queryKey[0] === "resellers" ? fixture.shops : queryKey[0] === "traffic" ? fixture.report : queryKey[0] === "go-capabilities" ? { nodes: [] } : [],
      isSuccess: true,
    };
  },
}));
vi.mock("@/hooks/use-live-sessions", () => ({
  useOnlineUserIds: () => ({ data: [7, 8], isSuccess: true }),
  useOnlineSessionCounts: () => ({ data: fixture.counts, isSuccess: !fixture.countError, isError: fixture.countError }),
}));
vi.mock("@/components/providers/admin-session-provider", () => ({ useAdminSession: () => ({ id: 1, role: fixture.actorRole, permissions: ["users.write"] }) }));
vi.mock("@/components/providers/i18n-provider", () => ({ useI18n: () => ({ t: (key: string) => key }) }));
vi.mock("@/components/providers/panel-prefix-provider", () => ({ usePanelPath: () => (route: string) => fixture.prefix ? `/${fixture.prefix}${route}` : route }));
vi.mock("@/hooks/use-reseller-scope", () => ({ useResellerScope: () => ({ allowedProtocols: undefined }) }));
vi.mock("@/components/users/users-list-filters", () => ({ UsersListFilters: () => null }));
vi.mock("@/components/layout/shell-heading", () => ({ ShellHeading: ({ children }: { children: ReactNode }) => children }));
vi.mock("@/components/enterprise/page-header", () => ({ PageHeader: () => null }));
vi.mock("@/components/users/users-responsive-list", () => ({
  UsersResponsiveList: ({ table }: {
    table: { getRowModel(): { rows: { id: string; getAllCells(): { column: { id: string; columnDef: { cell: React.ElementType } }; getContext(): object }[] }[] } };
  }) => createElement("div", null, table.getRowModel().rows.map((row) => {
    return row.getAllCells().filter((item) => ["connections", "username"].includes(item.column.id)).map((cell) =>
      createElement(cell.column.columnDef.cell, { ...cell.getContext(), key: `${row.id}-${cell.column.id}` }),
    );
  })),
}));

import { GoUsersPage } from "./go-users-page";

describe("Go panel live user projections", () => {
  it("shows cross-node live connection counts over capped and unlimited limits", () => {
    const html = renderToStaticMarkup(createElement(GoUsersPage, {}));
    expect(html).toContain(">1/2<");
    expect(html).toContain(">1/∞<");
  });

  it("marks cached counts unconfirmed after a failed live refresh", () => {
    fixture.countError = true;
    try {
      const html = renderToStaticMarkup(createElement(GoUsersPage, {}));
      expect(html).toContain(">—/2<");
      expect(html).toContain(">—/∞<");
    } finally {
      fixture.countError = false;
    }
  });

  it("renders a user's protocol report independently of the WireGuard status", () => {
    const html = renderToStaticMarkup(createElement(GoUsersPage, { userID: 7 }));
    expect(html).toContain("data-user-detail-traffic");
    expect(html).toContain("OpenVPN");
    expect(html).toContain("4.10 KB");
  });
});

describe("Go Users ownership view", () => {
  it("uses the same primary emphasis as the panel's other create actions", () => {
    const html = renderToStaticMarkup(createElement(GoUsersPage, {}));
    expect(html).toMatch(/<button[^>]*data-panel-primary-emphasis[^>]*>(?:(?!<\/button>)[\s\S])*users.createUser<\/button>/);
  });

  it("shows owner counts above the toolbar and never includes search or status in their query", () => {
    fixture.search = "owner=12&username=specific&status=expired";
    try {
      const html = renderToStaticMarkup(createElement(GoUsersPage, {}));
      expect(html.indexOf("data-users-stat-strip")).toBeGreaterThan(-1);
      expect(html.indexOf("data-users-stat-strip")).toBeLessThan(html.indexOf("data-users-toolbar"));
      expect(html).toContain(">14<");
      expect(html).toContain('data-stat-key="expired"');
      const strip = html.match(/data-users-stat-strip(?:="[^"]*")?[^>]*>([\s\S]*?)<\/div>/)?.[1];
      expect(strip).toBeDefined();
      expect(strip).not.toMatch(/<button|role="button"|aria-pressed|tabindex|<a[ >]/i);
      expect(strip?.match(/data-stat-key=/g)).toHaveLength(4);
      expect(fixture.queryOptions.get("go-users-stats")).toMatchObject({ queryKey: ["go-users-stats", "admin:1", "12"], refetchIntervalInBackground: false });
      fixture.actorRole = "reseller";
      renderToStaticMarkup(createElement(GoUsersPage, {}));
      expect(fixture.queryOptions.get("go-users-stats")?.queryKey).toEqual(["go-users-stats", "reseller:1", undefined]);
    } finally { fixture.search = ""; fixture.actorRole = "admin"; }
  });

  it("only requests the admin's own accounts by default", () => {
    const html = renderToStaticMarkup(createElement(GoUsersPage, {}));
    expect(fixture.listArgs[6]).toBe("mine");
    expect(fixture.resellerEnabled).toBe(true);
    expect(html).not.toContain("ExactShop");
  });

  it("reopens a filtered URL without resetting the page and links back from details", () => {
    fixture.search = "owner=12&username=alice&status=disabled&protocol=wireguard&page=2";
    try {
      const html = renderToStaticMarkup(createElement(GoUsersPage, {}));
      expect(fixture.listArgs.slice(2, 7)).toEqual([2, "alice", "disabled", "wireguard", "12"]);
      expect(html).toContain('href="/users/7?username=alice&amp;status=disabled&amp;protocol=wireguard&amp;owner=12&amp;page=2"');
      const detail = renderToStaticMarkup(createElement(GoUsersPage, { userID: 7 }));
      expect(detail).toContain('href="/users?username=alice&amp;status=disabled&amp;protocol=wireguard&amp;owner=12&amp;page=2"');
    } finally { fixture.search = ""; }
  });

  it("falls back to Mine immediately when the selected reseller no longer exists", () => {
    fixture.search = "owner=99&page=8";
    try {
      renderToStaticMarkup(createElement(GoUsersPage, {}));
      expect(fixture.listArgs.slice(2, 7)).toEqual([1, "", "all", "all", "mine"]);
    } finally { fixture.search = ""; }
  });

  it("shows owner names only in the admin's All view", () => {
    fixture.search = "owner=all";
    try {
      const all = renderToStaticMarkup(createElement(GoUsersPage, {}));
      expect(fixture.listArgs[6]).toBe("all");
      expect(all.match(/data-user-owner/g)).toHaveLength(1);
      expect(all).toContain("ExactShop");
      fixture.actorRole = "reseller";
      const reseller = renderToStaticMarkup(createElement(GoUsersPage, {}));
      expect(fixture.listArgs[6]).toBeUndefined();
      expect(fixture.resellerEnabled).toBe(false);
      expect(reseller).not.toContain("ExactShop");
    } finally {
      fixture.search = "";
      fixture.actorRole = "admin";
    }
  });
});

describe("Go Users refresh cadence", () => {
  it("refreshes the table more slowly than provisioning work", () => {
    renderToStaticMarkup(createElement(GoUsersPage, {}));
    const query = fixture.queryOptions.get("go-users")!;
    const interval = query.refetchInterval as (query: { state: { data?: { items: unknown[] } } }) => number;
    expect(interval({ state: { data: { items: fixture.users } } })).toBe(15_000);
    expect(interval({ state: { data: { items: [{ node_sync_state: "pending" }] } } })).toBe(2_000);
    expect(query.refetchOnMount).toBe(true);
    expect(query.refetchIntervalInBackground).toBe(false);
  });

  it("keeps live sessions faster than historical usage on user detail", () => {
    renderToStaticMarkup(createElement(GoUsersPage, { userID: 7 }));
    expect(fixture.queryOptions.get("go-user-sessions")).toMatchObject({
      refetchInterval: 2_000, refetchIntervalInBackground: false, refetchOnMount: true,
    });
    expect(fixture.queryOptions.get("traffic")).toMatchObject({
      refetchInterval: 15_000, refetchIntervalInBackground: false, refetchOnMount: true,
    });
  });

  it("preserves custom panel prefix on user row and detail back links", () => {
    fixture.prefix = "drillpanel";
    try {
      const listHtml = renderToStaticMarkup(createElement(GoUsersPage, {}));
      expect(listHtml).toContain('href="/drillpanel/users/7"');
      expect(listHtml).toContain('href="/drillpanel/users/8"');
      const detailHtml = renderToStaticMarkup(createElement(GoUsersPage, { userID: 7 }));
      expect(detailHtml).toContain('href="/drillpanel/users"');
    } finally {
      fixture.prefix = "";
    }
  });
});
