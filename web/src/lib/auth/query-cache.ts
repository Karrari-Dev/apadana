import type { QueryClient } from "@tanstack/react-query";
import { getStoredAdmin, type AdminProfile } from "@/lib/auth/session";

export function actorCacheKey(
  admin: Pick<AdminProfile, "id" | "role"> | null | undefined,
): string {
  if (!admin) return "anon";
  return `${admin.role}:${admin.id}`;
}

export function currentActorCacheKey(): string {
  return actorCacheKey(getStoredAdmin());
}


export function resetPanelQueryCache(queryClient: QueryClient): void {
  void queryClient.cancelQueries();
  queryClient.clear();
}
