export function buildSubscriptionUrlFromToken(token: string): string {
  const path = `/sub/${token}`;
  if (typeof window !== "undefined") {
    return `${window.location.origin}${path}`;
  }
  return path;
}

export function buildSubscriptionPath(token: string): string {
  return `/sub/${token}`;
}
