export type WsLocation = {
  protocol: string;
  hostname: string;
  port: string;
};

const REALTIME_PREFIX = "/api/v1/realtime/";

function isLoopbackHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, "").toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "0.0.0.0";
}

function hostnameFromOrigin(origin: string): string {
  try {
    const url = new URL(origin.includes("://") ? origin : `http://${origin}`);
    return url.hostname;
  } catch {
    return origin.split("/")[0].split(":")[0];
  }
}


export function resolveWsUrl(topic: string, location?: WsLocation): string {
  const loc =
    location ??
    (typeof window !== "undefined"
      ? {
          protocol: window.location.protocol,
          hostname: window.location.hostname,
          port: window.location.port,
        }
      : { protocol: "http:", hostname: "localhost", port: "3000" });

  const override = process.env.NEXT_PUBLIC_REALTIME_WS_ORIGIN?.trim();
  const overrideUsable =
    Boolean(override) &&
    !(isLoopbackHost(hostnameFromOrigin(override ?? "")) && !isLoopbackHost(loc.hostname));
  if (override && overrideUsable) {
    const base = override.replace(/\/$/, "");
    const proto = base.startsWith("https") ? "wss:" : "ws:";
    const hostPart = base.replace(/^https?:\/\//, "");
    return `${proto}//${hostPart}${REALTIME_PREFIX}${encodeURIComponent(topic)}`;
  }

  const proto = loc.protocol === "https:" ? "wss:" : "ws:";
  const host = loc.port ? `${loc.hostname}:${loc.port}` : loc.hostname;
  return `${proto}//${host}${REALTIME_PREFIX}${encodeURIComponent(topic)}`;
}
