export function currentBrowserPort(): number {
  if (typeof window === "undefined") return 3000;
  if (window.location.port) return Number(window.location.port);
  return window.location.protocol === "https:" ? 443 : 80;
}

export function uniquePorts(...values: number[]): number[] {
  const seen = new Set<number>();
  const ports: number[] = [];
  for (const value of values) {
    if (!Number.isInteger(value) || value < 1 || value > 65535) continue;
    if (seen.has(value)) continue;
    seen.add(value);
    ports.push(value);
  }
  return ports;
}


function abortAfter(ms: number): AbortSignal {
  if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
    return AbortSignal.timeout(ms);
  }
  const controller = new AbortController();
  window.setTimeout(() => controller.abort(), ms);
  return controller.signal;
}

export class RestoreOperationFailedError extends Error {}

async function probePort(
  protocol: string, host: string, port: number, operationId?: string,
): Promise<boolean> {
  const query = operationId ? `?restore_operation_id=${encodeURIComponent(operationId)}` : "";
  const healthUrl = `${protocol}//${host}:${port}/api/v1/settings/panel/public${query}`;
  try {
    const response = await fetch(healthUrl, {
      cache: "no-store",
      mode: "cors",
      signal: abortAfter(800),
    });
    if (response.ok) {
      if (!operationId) return true;
      const payload = await response.json();
      const result = payload?.restore_operation;
      if (result?.operation_id !== operationId) return false;
      if (result.status === "failed") {
        throw new RestoreOperationFailedError("Restore failed; check server recovery status.");
      }
      return result.status === "completed";
    }
  } catch (error) {
    if (error instanceof RestoreOperationFailedError) throw error;
  }

  try {
    await fetch(`${protocol}//${host}:${port}/`, {
      cache: "no-store",
      mode: "no-cors",
      signal: abortAfter(350),
    });
    return false;
  } catch {
    return false;
  }
}

export async function waitForPanelReconnect(
  ports: number[],
  timeoutMs = 90_000,
  intervalMs = 400,
  operationId?: string,
): Promise<{ ready: true; port: number } | { ready: false }> {
  if (operationId !== undefined && !/^[0-9a-f]{32}$/.test(operationId)) return { ready: false };
  const candidates = uniquePorts(...ports);
  if (!candidates.length) return { ready: false };

  const host = window.location.hostname;
  const protocol = window.location.protocol;
  const deadline = Date.now() + timeoutMs;
  await new Promise((resolve) => setTimeout(resolve, 40));

  while (Date.now() < deadline) {
    for (const port of candidates) {
      if (await probePort(protocol, host, port, operationId)) {
        await new Promise((resolve) => setTimeout(resolve, 120));
        if (await probePort(protocol, host, port, operationId)) {
          return { ready: true, port };
        }
      }
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  return { ready: false };
}

export async function waitForUiPort(
  host: string,
  port: number,
  timeoutMs = 90_000,
  intervalMs = 120,
): Promise<boolean> {
  void host;
  const result = await waitForPanelReconnect([port], timeoutMs, intervalMs);
  return result.ready;
}

function panelUrlOrigin(absoluteUrl: string): string | null {
  try {
    return new URL(absoluteUrl).origin;
  } catch {
    return null;
  }
}

function isCrossOriginPanelUrl(absoluteUrl: string): boolean {
  if (typeof window === "undefined") return false;
  const origin = panelUrlOrigin(absoluteUrl);
  return Boolean(origin && origin !== window.location.origin);
}

async function probeCrossOriginPanelLogin(absoluteUrl: string): Promise<boolean> {
  const target = new URL(absoluteUrl);
  const publicUrl = `${target.origin}/api/v1/settings/panel/public`;
  try {
    const pub = await fetch(publicUrl, {
      cache: "no-store",
      mode: "cors",
      signal: abortAfter(900),
    });
    if (!pub.ok) return false;
  } catch {
    return false;
  }

  try {
    const login = await fetch(absoluteUrl, {
      cache: "no-store",
      redirect: "follow",
      mode: "cors",
      signal: abortAfter(1_200),
    });
    if (!login.ok) return false;
    const type = (login.headers.get("content-type") || "").toLowerCase();
    if (type.includes("application/json")) return false;
    const body = await login.clone().text();
    const snippet = body.slice(0, 120).toLowerCase();
    const hasHtml = snippet.includes("<!doctype") || snippet.includes("<html");
    const isJsonError = body.includes('"detail"') && body.includes("Not Found");
    if (!hasHtml || isJsonError) return false;
    if (body.includes("__APADANA_PUBLIC_PREFIX__")) return true;
    return true;
  } catch {
    try {
      await fetch(absoluteUrl, {
        cache: "no-store",
        mode: "no-cors",
        signal: abortAfter(800),
      });
      return false;
    } catch {
      return false;
    }
  }
}


export async function waitForPanelPath(
  absoluteUrl: string,
  timeoutMs = 12_000,
  intervalMs = 150,
): Promise<boolean> {
  const crossOrigin = isCrossOriginPanelUrl(absoluteUrl);
  const deadline = Date.now() + timeoutMs;
  await new Promise((resolve) => setTimeout(resolve, 50));

  while (Date.now() < deadline) {
    if (crossOrigin) {
      if (await probeCrossOriginPanelLogin(absoluteUrl)) {
        return true;
      }
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
      continue;
    }
    try {
      const response = await fetch(absoluteUrl, {
        cache: "no-store",
        redirect: "follow",
        mode: "cors",
        signal: abortAfter(1_200),
      });
      if (response.ok) {
        const type = (response.headers.get("content-type") || "").toLowerCase();
        if (type.includes("application/json")) {
        } else if (type.includes("text/html") || type.includes("text/plain") || !type) {
          const body = await response.clone().text();
          const snippet = body.slice(0, 120).toLowerCase();
          const hasHtml = snippet.includes("<!doctype") || snippet.includes("<html");
          const isJsonError = body.includes('"detail"') && body.includes("Not Found");
          const hasBootstrap = body.includes("__APADANA_PUBLIC_PREFIX__");
          const csp = (response.headers.get("content-security-policy") || "").toLowerCase();
          const cspBlocksInline =
            csp.includes("script-src") &&
            !csp.includes("'unsafe-inline'") &&
            csp.includes("nonce-");
          if (hasHtml && !isJsonError && hasBootstrap && !cspBlocksInline) {
            return true;
          }
        }
      }
    } catch {
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  return false;
}

export async function probePanelPort(port: number, timeoutMs = 12_000): Promise<boolean> {
  const origin = buildPanelOrigin(port);
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${origin}/api/v1/settings/panel/public`, {
        cache: "no-store",
        mode: "cors",
        signal: abortAfter(700),
      });
      if (response.ok) return true;
    } catch {
    }
    try {
      await fetch(`${origin}/api/v1/settings/panel/public`, {
        cache: "no-store",
        mode: "no-cors",
        signal: abortAfter(700),
      });
      return true;
    } catch {
    }
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  return false;
}

export function buildPanelOrigin(port: number): string {
  const protocol = typeof window === "undefined" ? "http:" : window.location.protocol;
  const hostname = typeof window === "undefined" ? "127.0.0.1" : window.location.hostname;
  if (port === 443 && protocol === "https:") {
    return `${protocol}//${hostname}`;
  }
  if (port === 80 && protocol === "http:") {
    return `${protocol}//${hostname}`;
  }
  return `${protocol}//${hostname}:${port}`;
}

export function buildPanelPath(pathPrefix: string, route: string): string {
  const normalized = route.startsWith("/") ? route : `/${route}`;
  const prefix = pathPrefix.trim().replace(/^\/+|\/+$/g, "");
  let path = prefix ? `/${prefix}${normalized}` : normalized;
  if (path !== "/" && !path.endsWith("/")) {
    path = `${path}/`;
  }
  return path;
}
