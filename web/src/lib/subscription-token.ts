

let bootCaptured = false;
let bootToken = "";

export function tokenFromPathname(pathname: string | null | undefined): string {
  if (!pathname) return "";
  const parts = pathname.split("/").filter(Boolean);
  if (parts.length < 2) return "";
  const raw = parts[parts.length - 1] ?? "";
  if (!raw || raw === "_") return "";
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

function firstParam(value: string | string[] | undefined): string | undefined {
  if (typeof value === "string") return value;
  if (Array.isArray(value) && typeof value[0] === "string") return value[0];
  return undefined;
}

function captureBootToken(): void {
  if (typeof window === "undefined") return;
  const live = tokenFromPathname(window.location.pathname);
  if (live) {
    bootToken = live;
    bootCaptured = true;
    return;
  }
  if (!bootCaptured) {
    bootToken = "";
    bootCaptured = true;
  }
}

if (typeof window !== "undefined") {
  captureBootToken();
}

export function resolveSubscriptionToken(
  paramToken: string | string[] | undefined,
  pathname: string | null | undefined,
): string {
  const raw = firstParam(paramToken);
  if (raw && raw !== "_") {
    try {
      return decodeURIComponent(raw);
    } catch {
      return raw;
    }
  }
  captureBootToken();
  if (bootToken) return bootToken;
  if (typeof window !== "undefined") {
    const live = tokenFromPathname(window.location.pathname);
    if (live) return live;
  }
  return tokenFromPathname(pathname);
}

export function resetSubscriptionTokenBootForTests(): void {
  bootToken = "";
  bootCaptured = false;
}
