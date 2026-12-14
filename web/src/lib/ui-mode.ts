export type UiMode = "admin" | "subscription";

declare global {
  interface Window {
    __UI_MODE?: UiMode;
    __APADANA_UI_MODE?: UiMode;
  }
}

export function getUiMode(): UiMode {
  if (typeof window !== "undefined") {
    const mode = window.__UI_MODE ?? window.__APADANA_UI_MODE;
    if (mode === "subscription" || mode === "admin") return mode;
  }
  return "admin";
}

export function isSubscriptionUiMode(): boolean {
  return getUiMode() === "subscription";
}
