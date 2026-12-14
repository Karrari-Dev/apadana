export function subscriptionLinkQueryKey(userId: number) {
  return ["users", userId, "subscription-link"] as const;
}

export function isSubscriptionLinkQueryKey(queryKey: unknown): boolean {
  return (
    Array.isArray(queryKey) &&
    queryKey[0] === "users" &&
    queryKey[2] === "subscription-link"
  );
}
