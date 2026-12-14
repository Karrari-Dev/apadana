
export function userIdFromPathname(pathname: string | null | undefined): number {
  if (!pathname) return 0;
  const parts = pathname.split("/").filter(Boolean);
  const usersIdx = parts.findIndex((part) => part.toLowerCase() === "users");
  if (usersIdx < 0) return 0;
  const raw = parts[usersIdx + 1] ?? "";
  if (!raw || raw === "_" || raw === "[id]") return 0;
  const id = Number(raw);
  return Number.isInteger(id) && id > 0 ? id : 0;
}

export function resolveUserId(paramId: string | undefined, pathname: string | null | undefined): number {
  if (paramId && paramId !== "_" && paramId !== "[id]") {
    const fromParam = Number(paramId);
    if (Number.isInteger(fromParam) && fromParam > 0) return fromParam;
  }
  if (typeof window !== "undefined") {
    const fromWindow = userIdFromPathname(window.location.pathname);
    if (fromWindow > 0) return fromWindow;
  }
  return userIdFromPathname(pathname);
}
