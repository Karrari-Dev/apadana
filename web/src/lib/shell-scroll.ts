export function resetDocumentScroll(): void {
  if (typeof window === "undefined") return;
  const html = document.documentElement;
  const body = document.body;
  html.scrollTop = 0;
  body.scrollTop = 0;
  window.scrollTo(0, 0);
}

export function resetMainScroll(): void {
  if (typeof document === "undefined") return;
  const main = document.getElementById("main-content");
  if (main) main.scrollTop = 0;
}

export function resetShellScroll(): void {
  resetDocumentScroll();
  resetMainScroll();
}
