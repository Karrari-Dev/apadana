export type PanelApiScheme = "http" | "https";

export const NODE_API_PORT = 8000;

const HTTP_SCHEME = /^https?:\/\//i;
const DNS_LABEL = /^[a-z\d](?:[a-z\d-]{0,61}[a-z\d])?$/i;
const HOST_AND_PORT = /^(?:\[[a-f\d:.]+\]|[^\[\]:]+)(?::\d+)?$/i;
const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function panelApiHost(raw = ""): string | undefined {
  const value = raw.trim().replace(HTTP_SCHEME, "");
  const authority = value.split("/")[0];
  if (!HOST_AND_PORT.test(authority) || /[\s\\?#]/.test(value) || /[@%]/.test(authority)) return undefined;

  try {
    const { hostname } = new URL(`http://${value}`);
    if (hostname.startsWith("[")) return hostname;
    const domain = hostname.replace(/\.$/, "");
    return domain.length <= 253 && domain.split(".").every((label) => DNS_LABEL.test(label))
      ? hostname
      : undefined;
  } catch {
    return undefined;
  }
}

export function panelApiNeedsDomain(scheme: PanelApiScheme, host: string): boolean {
  const hostname = panelApiHost(host);
  return scheme === "https" && !!hostname && (IPV4.test(hostname) || hostname.startsWith("["));
}

export function resolvePanelApiAddress(
  scheme: PanelApiScheme,
  raw: string,
  fallbackHost: string,
): string | undefined {
  const host = panelApiHost(raw.trim() || fallbackHost);
  if (!host || panelApiNeedsDomain(scheme, host)) return undefined;
  return `${scheme}://${host}:${NODE_API_PORT}`;
}

export function panelApiDefaults(origin = "", ...fallbacks: (string | undefined)[]): { host: string; scheme: PanelApiScheme } {
  const scheme = origin.startsWith("https://") ? "https" : "http";
  const host = panelApiHost(origin);
  if (host && !panelApiNeedsDomain(scheme, host)) return { host, scheme };
  for (const raw of fallbacks) {
    const fallback = panelApiHost(raw);
    if (fallback) return { host: fallback, scheme: "http" };
  }
  return { host: "", scheme: "http" };
}
