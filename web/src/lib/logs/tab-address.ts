const AUDIT_QUERY_KEYS = ["tab", "action", "actor", "target", "from", "to", "page"] as const;

export type LogTab = "events" | "audit";

export function logTabFromSearch(search: string): LogTab {
  return new URLSearchParams(search).get("tab") === "audit" ? "audit" : "events";
}

export function logTabAddress(href: string, tab: LogTab): string {
  const url = new URL(href, "http://panel.local");
  if (tab === "audit") url.searchParams.set("tab", "audit");
  else for (const key of AUDIT_QUERY_KEYS) url.searchParams.delete(key);
  return `${url.pathname}${url.search}${url.hash}`;
}
