
let suppressed = false;

export function setSuppressLoginRedirect(next: boolean): void {
  suppressed = next;
}

export function isLoginRedirectSuppressed(): boolean {
  return suppressed;
}
