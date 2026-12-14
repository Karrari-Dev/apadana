export const GO_BACKEND = process.env.NEXT_PUBLIC_APADANA_BACKEND === "go";

export function isGoProductRoute(path: string): boolean {
  const route = path.length > 1 && path.endsWith("/") ? path.slice(0, -1) : path;
  return route == "/" || route == "/users" || route.startsWith("/users/") || route === "/nodes" || route === "/resellers" || route === "/sessions" || route === "/settings" || route === "/dashboard" || route === "/traffic" || route === "/logs" || route === "/api-keys" || route === "/api-docs";
}

export const GO_UNAVAILABLE_EN = "This capability is not available in this WireGuard build.";
export const GO_UNAVAILABLE_FA = "این قابلیت در این نسخهٔ وایرگارد هنوز آماده نیست.";

export interface GoNode { id: number; name: string; is_main: boolean; protocols: string[] }
export interface GoCapabilities {
  version: "1.0.1"; protocols: string[]; managed_policies: boolean;
  device_connection_limit: false; sessions: false; subscription: false; bulk: boolean;
  nodes: GoNode[];
}
