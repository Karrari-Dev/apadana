const REBIND_LOGIN_KEY = "apadana_rebind_login";

export function setPendingRebindLogin(absoluteUrl: string): void {
  try {
    sessionStorage.setItem(REBIND_LOGIN_KEY, absoluteUrl);
  } catch {
  }
}

export function clearPendingRebindLogin(): void {
  try {
    sessionStorage.removeItem(REBIND_LOGIN_KEY);
  } catch {
  }
}

export function readPendingRebindLogin(): string | null {
  try {
    return sessionStorage.getItem(REBIND_LOGIN_KEY);
  } catch {
    return null;
  }
}

function effectivePort(url: Pick<URL, "port" | "protocol">): string {
  if (url.port) return url.port;
  return url.protocol === "https:" ? "443" : "80";
}


export function consumePendingRebindLogin(): boolean {
  if (typeof window === "undefined") return false;
  const pending = readPendingRebindLogin();
  if (!pending) return false;
  try {
    const want = new URL(pending, window.location.href);
    const here = window.location;
    if (want.hostname !== here.hostname) {
      clearPendingRebindLogin();
      return false;
    }
    const wantPort = effectivePort(want);
    const herePort = effectivePort(here);
    const normPath = (p: string) => p.replace(/\/+$/, "") || "/";
    const samePlace =
      wantPort === herePort && normPath(want.pathname) === normPath(here.pathname);
    if (samePlace) {
      clearPendingRebindLogin();
      return false;
    }
    const herePath = normPath(here.pathname);
    const wantPath = normPath(want.pathname);
    if (herePath.endsWith("/login") && wantPath.endsWith("/login") && wantPort !== herePort) {
      clearPendingRebindLogin();
      return false;
    }
    window.location.replace(want.href);
    return true;
  } catch {
    clearPendingRebindLogin();
    return false;
  }
}
