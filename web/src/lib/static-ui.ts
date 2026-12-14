

export const APADANA_STATIC_UI_MARKER =
  (process.env.NEXT_PUBLIC_APADANA_STATIC_UI || "").trim() === "1"
    ? "APADANA_STATIC_UI_ON"
    : "APADANA_STATIC_UI_OFF";

export function isStaticUi(): boolean {
  return APADANA_STATIC_UI_MARKER === "APADANA_STATIC_UI_ON";
}

export function normalizeRoutePath(pathname: string): string {
  const raw = (pathname || "/").split("?")[0] || "/";
  const trimmed = raw.replace(/\/+$/, "");
  return trimmed || "/";
}


export function isAlreadyOnAdminLogin(
  pathname: string,
  prefixedLoginPath: string,
): boolean {
  const here = normalizeRoutePath(pathname);
  const want = normalizeRoutePath(prefixedLoginPath);
  if (here === want) return true;
  if (here === "/login") return true;
  const parts = here.split("/").filter(Boolean);
  return parts.length >= 1 && parts[parts.length - 1] === "login";
}
