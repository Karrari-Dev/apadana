export function isNavItemActive(internalPath: string, href: string): boolean {
  if (href === "/dashboard") {
    return internalPath === "/dashboard" || internalPath === "/dashboard/" || internalPath === "/";
  }
  if (href === "/users") {
    return internalPath === "/users" || internalPath.startsWith("/users/");
  }
  return internalPath === href || internalPath.startsWith(`${href}/`);
}

export const navLinkClass = (active: boolean) =>
  active ? "nav-link-active" : "nav-link-idle";

export const navLinkBase =
  "nav-link-base relative flex min-w-0 items-center gap-3 rounded-[10px] px-3 py-2.5 text-sm font-medium transition-all duration-[180ms]";
