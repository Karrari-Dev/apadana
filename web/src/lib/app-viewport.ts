
export const DESKTOP_SITE_PINCH_UP = 1.1;
export const DESKTOP_SITE_PINCH_DOWN = 0.9;
export const DESKTOP_SITE_RELOCK_UP = 1.06;
export const DESKTOP_SITE_RELOCK_DOWN = 0.94;

let desktopBaselineScale: number | null = null;
let desktopBaselineVisualWidth: number | null = null;
let desktopShellUnfixed = false;

export function resetDesktopBaselineScale(): void {
  desktopBaselineScale = null;
  desktopBaselineVisualWidth = null;
  desktopShellUnfixed = false;
}
export const APP_VIEWPORT_VARS = {
  height: "--app-height",
  width: "--app-width",
  offsetTop: "--app-offset-top",
  offsetLeft: "--app-offset-left",
  layoutWidth: "--app-layout-width",
} as const;

export const VIEWPORT_ZOOM_ATTR = "data-viewport-zoom";
export const PAGE_ZOOM_ATTR = "data-page-zoom";
export const BROWSER_ZOOM_ATTR = "data-browser-zoom";
export const DESKTOP_SITE_ATTR = "data-desktop-site";
export const APP_LAYOUT_ATTR = "data-app-layout";
export const APP_COMPACT_ATTR = "data-app-compact";

export const VIEWPORT_ZOOM_IN_SCALE = 1.02;
export const VIEWPORT_ZOOM_IN_WIDTH_RATIO = 0.9;
export const PAGE_ZOOM_RATIO = 1.08;
export const LAYOUT_WIDE_MIN_PX = 768;
export const LAYOUT_COMPACT_MAX_PX = 640;
export const DESKTOP_SITE_LAYOUT_MIN_PX = 980;
export const PHONE_SCREEN_SHORT_MAX_PX = 600;

export type AppViewportBox = {
  height: number;
  width: number;
  offsetTop: number;
  offsetLeft: number;
  zoomed: boolean;
  pageZoom: boolean;
  desktopSite: boolean;
};

type VisualBox = {
  height: number;
  width: number;
  offsetTop: number;
  offsetLeft: number;
  scale?: number;
};

export type WindowBox = {
  innerHeight: number;
  innerWidth: number;
  outerWidth?: number;
  outerHeight?: number;
};

export type ScreenBox = {
  width: number;
  height: number;
};

export type ViewportRect = {
  top: number;
  left: number;
  bottom: number;
  right: number;
  width: number;
  height: number;
};

export function rectRelativeToBox(rect: ViewportRect, box: { top: number; left: number }): ViewportRect {
  return {
    top: rect.top - box.top,
    left: rect.left - box.left,
    bottom: rect.bottom - box.top,
    right: rect.right - box.left,
    width: rect.width,
    height: rect.height,
  };
}

export function visualScale(visual: VisualBox | null | undefined): number | null {
  const scale = visual?.scale;
  if (typeof scale !== "number" || !Number.isFinite(scale)) return null;
  return scale;
}

export function isViewportZoomed(
  visual: VisualBox | null | undefined,
  win?: WindowBox,
): boolean {
  const scale = visualScale(visual);
  if (scale != null) {
    if (scale > VIEWPORT_ZOOM_IN_SCALE) return true;
    if (scale < 1 / VIEWPORT_ZOOM_IN_SCALE) return false;
  }
  const visualWidth = visual?.width;
  const innerWidth = win?.innerWidth;
  return (
    typeof visualWidth === "number" &&
    visualWidth > 0 &&
    typeof innerWidth === "number" &&
    innerWidth > 0 &&
    visualWidth < innerWidth * VIEWPORT_ZOOM_IN_WIDTH_RATIO
  );
}

export function isViewportZoomedOut(visual: VisualBox | null | undefined): boolean {
  const scale = visualScale(visual);
  return scale != null && scale < 1 / VIEWPORT_ZOOM_IN_SCALE;
}

export function isNativeCameraZoom(
  visual: VisualBox | null | undefined,
  win?: WindowBox,
): boolean {
  return isViewportZoomedOut(visual) || isViewportZoomed(visual, win);
}


export function isMobileDesktopSite(
  visual: VisualBox | null | undefined,
  win: WindowBox,
  screen?: ScreenBox | null,
): boolean {
  const innerW = win.innerWidth;
  if (typeof innerW !== "number" || innerW < DESKTOP_SITE_LAYOUT_MIN_PX) return false;
  const sw = screen?.width;
  const sh = screen?.height;
  if (typeof sw === "number" && typeof sh === "number" && sw >= 1 && sh >= 1) {
    const shortSide = Math.min(sw, sh);
    if (shortSide < PHONE_SCREEN_SHORT_MAX_PX && innerW > shortSide * 1.15) return true;
  }
  const visualW = visual?.width;
  return (
    isViewportZoomedOut(visual) &&
    typeof visualW === "number" &&
    visualW > 0 &&
    visualW < PHONE_SCREEN_SHORT_MAX_PX &&
    innerW > visualW * 1.15
  );
}


export function shouldUnfixShell(
  visual: VisualBox | null | undefined,
  win: WindowBox,
  screen?: ScreenBox | null,
): boolean {
  if (isMobileDesktopSite(visual, win, screen)) {
    return desktopSiteShouldUnfix(visual, win);
  }
  desktopBaselineScale = null;
  desktopBaselineVisualWidth = null;
  desktopShellUnfixed = false;
  if (isViewportZoomed(visual, win)) return true;
  return isViewportZoomedOut(visual);
}

function desktopRatioAway(ratio: number, unfixed: boolean): boolean {
  if (unfixed) {
    return ratio > DESKTOP_SITE_RELOCK_UP || ratio < DESKTOP_SITE_RELOCK_DOWN;
  }
  return ratio > DESKTOP_SITE_PINCH_UP || ratio < DESKTOP_SITE_PINCH_DOWN;
}

function desktopSiteShouldUnfix(
  visual: VisualBox | null | undefined,
  win: WindowBox,
): boolean {
  const scale = visualScale(visual);
  const vw = visual?.width;
  const innerW = Math.max(1, win.innerWidth);

  if (typeof vw === "number" && vw >= innerW * VIEWPORT_ZOOM_IN_WIDTH_RATIO) {
    if (scale != null) desktopBaselineScale = scale;
    desktopBaselineVisualWidth = vw;
    desktopShellUnfixed = false;
    return false;
  }

  if (desktopBaselineScale == null && scale != null) desktopBaselineScale = scale;
  if (desktopBaselineVisualWidth == null && typeof vw === "number" && vw >= 1) {
    desktopBaselineVisualWidth = vw;
  }

  const scaleRatio =
    scale != null && desktopBaselineScale != null && desktopBaselineScale > 0
      ? scale / desktopBaselineScale
      : 1;
  const widthRatio =
    typeof vw === "number" && desktopBaselineVisualWidth != null && desktopBaselineVisualWidth > 0
      ? vw / desktopBaselineVisualWidth
      : 1;

  const away =
    desktopRatioAway(scaleRatio, desktopShellUnfixed) ||
    desktopRatioAway(widthRatio, desktopShellUnfixed);
  desktopShellUnfixed = away;
  return away;
}


export function isBrowserPageZoom(win: WindowBox): boolean {
  const outerW = win.outerWidth ?? 0;
  const outerH = win.outerHeight ?? 0;
  const innerW = win.innerWidth;
  const innerH = win.innerHeight;
  if (outerW < 1 || outerH < 1 || innerW < 1 || innerH < 1) return false;
  return outerW / innerW > PAGE_ZOOM_RATIO && outerH / innerH > PAGE_ZOOM_RATIO;
}

export function layoutModeForWidth(width: number): "wide" | "narrow" {
  return width >= LAYOUT_WIDE_MIN_PX ? "wide" : "narrow";
}

function followVisualChrome(visual: VisualBox | null | undefined, unfix: boolean): boolean {
  if (unfix || !visual) return false;
  const scale = visualScale(visual);
  if (scale == null) return true;
  return Math.abs(scale - 1) <= VIEWPORT_ZOOM_IN_SCALE - 1;
}


export function desktopSiteChromeHeight(
  visual: VisualBox | null | undefined,
  win: WindowBox,
): number {
  const innerH = Math.max(1, win.innerHeight);
  const innerW = Math.max(1, win.innerWidth);
  const vh = visual?.height;
  const vw = visual?.width;
  if (typeof vh !== "number" || vh < 1 || typeof vw !== "number" || vw < 1) return innerH;
  if (vw >= innerW * VIEWPORT_ZOOM_IN_WIDTH_RATIO) return Math.max(1, vh);
  const scale = visualScale(visual);
  if (scale != null && scale > 0 && scale < 1) return Math.max(1, vh / scale);
  return innerH;
}


export function readAppViewportBox(
  visual: VisualBox | null | undefined,
  win: WindowBox,
  screen?: ScreenBox | null,
): AppViewportBox {
  const innerW = Math.max(1, win.innerWidth);
  const innerH = Math.max(1, win.innerHeight);
  const cameraZoom = isNativeCameraZoom(visual, win);
  const desktopSite = isMobileDesktopSite(visual, win, screen);
  const unfix = shouldUnfixShell(visual, win, screen);
  const inset = followVisualChrome(visual, unfix || desktopSite);
  const chromeH = desktopSiteChromeHeight(visual, win);
  const visualH = visual?.height;
  const height = desktopSite
    ? unfix
      ? Math.max(innerH, chromeH)
      : chromeH
    : Math.max(
        1,
        unfix
          ? Math.max(innerH, typeof visualH === "number" && visualH > 0 ? visualH : 0)
          : inset && visualH
            ? visualH
            : innerH,
      );
  return {
    width: innerW,
    height,
    offsetTop: inset ? (visual?.offsetTop ?? 0) : 0,
    offsetLeft: inset ? (visual?.offsetLeft ?? 0) : 0,
    zoomed: cameraZoom,
    pageZoom: unfix,
    desktopSite,
  };
}

type ViewportRoot = {
  setAttribute: (name: string, value: string) => void;
  removeAttribute: (name: string) => void;
};

export function applyAppViewportBox(
  style: CSSStyleDeclaration,
  box: AppViewportBox,
  root?: ViewportRoot,
): void {
  style.setProperty(APP_VIEWPORT_VARS.height, `${box.height}px`);
  style.setProperty(APP_VIEWPORT_VARS.width, `${box.width}px`);
  style.setProperty(APP_VIEWPORT_VARS.offsetTop, `${box.offsetTop}px`);
  style.setProperty(APP_VIEWPORT_VARS.offsetLeft, `${box.offsetLeft}px`);
  style.setProperty(APP_VIEWPORT_VARS.layoutWidth, `${box.width}px`);
  if (root) {
    root.setAttribute(APP_LAYOUT_ATTR, layoutModeForWidth(box.width));
    if (box.width < LAYOUT_COMPACT_MAX_PX) root.setAttribute(APP_COMPACT_ATTR, "1");
    else root.removeAttribute(APP_COMPACT_ATTR);
    if (box.pageZoom) root.setAttribute(BROWSER_ZOOM_ATTR, "1");
    else root.removeAttribute(BROWSER_ZOOM_ATTR);
    if (box.desktopSite) root.setAttribute(DESKTOP_SITE_ATTR, "1");
    else root.removeAttribute(DESKTOP_SITE_ATTR);
    root.removeAttribute(PAGE_ZOOM_ATTR);
    root.removeAttribute(VIEWPORT_ZOOM_ATTR);
  }
}

export function resetAppViewportFreeze(): void {}

export function syncAppViewport(
  root: ViewportRoot & { style: CSSStyleDeclaration },
  visual: VisualBox | null | undefined,
  win: WindowBox,
  screen?: ScreenBox | null,
): AppViewportBox {
  const box = readAppViewportBox(visual, win, screen);
  applyAppViewportBox(root.style, box, root);
  return box;
}

export function viewportLockBootstrapScript(): string {
  const scaleIn = VIEWPORT_ZOOM_IN_SCALE;
  const widthRatio = VIEWPORT_ZOOM_IN_WIDTH_RATIO;
  const pinchUp = DESKTOP_SITE_PINCH_UP;
  const pinchDown = DESKTOP_SITE_PINCH_DOWN;
  const relockUp = DESKTOP_SITE_RELOCK_UP;
  const relockDown = DESKTOP_SITE_RELOCK_DOWN;
  const wideMin = LAYOUT_WIDE_MIN_PX;
  const compactMax = LAYOUT_COMPACT_MAX_PX;
  const desktopMin = DESKTOP_SITE_LAYOUT_MIN_PX;
  const phoneShort = PHONE_SCREEN_SHORT_MAX_PX;
  const zoomAttr = JSON.stringify(VIEWPORT_ZOOM_ATTR);
  const pageAttr = JSON.stringify(PAGE_ZOOM_ATTR);
  const cameraAttr = JSON.stringify(BROWSER_ZOOM_ATTR);
  const desktopAttr = JSON.stringify(DESKTOP_SITE_ATTR);
  const layoutAttr = JSON.stringify(APP_LAYOUT_ATTR);
  const compactAttr = JSON.stringify(APP_COMPACT_ATTR);
  const heightVar = JSON.stringify(APP_VIEWPORT_VARS.height);
  const widthVar = JSON.stringify(APP_VIEWPORT_VARS.width);
  const offsetTopVar = JSON.stringify(APP_VIEWPORT_VARS.offsetTop);
  const offsetLeftVar = JSON.stringify(APP_VIEWPORT_VARS.offsetLeft);
  const layoutWidthVar = JSON.stringify(APP_VIEWPORT_VARS.layoutWidth);
  return `(function(){try{var desktopBaselineScale=null,desktopBaselineVisualWidth=null,desktopUnfixed=false;function s(){var v=window.visualViewport;var r=document.documentElement;var iw=Math.max(1,window.innerWidth||1);var ih=Math.max(1,window.innerHeight||1);var sc=window.screen;var sw=sc&&sc.width?sc.width:0;var sh=sc&&sc.height?sc.height:0;var scale=v&&typeof v.scale==="number"?v.scale:NaN;var pinchIn=false;var pinchOut=false;if(typeof scale==="number"&&isFinite(scale)){if(scale>${scaleIn})pinchIn=true;if(scale<1/${scaleIn})pinchOut=true;}if(!pinchIn&&!pinchOut&&v&&v.width>0&&iw>0&&v.width<iw*${widthRatio})pinchIn=true;var shortSide=sw>0&&sh>0?Math.min(sw,sh):0;var visualW=v&&v.width>0?v.width:0;var desktop=iw>=${desktopMin}&&((shortSide>0&&shortSide<${phoneShort}&&iw>shortSide*1.15)||(pinchOut&&visualW>0&&visualW<${phoneShort}&&iw>visualW*1.15));var unfix=false;if(desktop){if(visualW>=iw*${widthRatio}){if(typeof scale==="number"&&isFinite(scale))desktopBaselineScale=scale;if(visualW>0)desktopBaselineVisualWidth=visualW;desktopUnfixed=false;unfix=false;}else{if(desktopBaselineScale==null&&typeof scale==="number"&&isFinite(scale))desktopBaselineScale=scale;if(desktopBaselineVisualWidth==null&&visualW>0)desktopBaselineVisualWidth=visualW;var sr=(typeof scale==="number"&&isFinite(scale)&&desktopBaselineScale)?scale/desktopBaselineScale:1;var wr=(desktopBaselineVisualWidth&&visualW>0)?visualW/desktopBaselineVisualWidth:1;var up=desktopUnfixed?${relockUp}:${pinchUp};var down=desktopUnfixed?${relockDown}:${pinchDown};unfix=sr>up||sr<down||wr>up||wr<down;desktopUnfixed=unfix;}}else{desktopBaselineScale=null;desktopBaselineVisualWidth=null;desktopUnfixed=false;unfix=pinchIn||pinchOut;}var inset=!unfix&&!desktop&&!!v;if(inset&&typeof scale==="number"&&isFinite(scale)&&Math.abs(scale-1)>${scaleIn}-1)inset=false;var w=iw;var vh=v&&v.height>0?v.height:0;var chromeH=ih;if(vh>0&&visualW>0&&visualW>=iw*${widthRatio})chromeH=vh;else if(vh>0&&typeof scale==="number"&&isFinite(scale)&&scale>0&&scale<1)chromeH=vh/scale;var h;if(desktop){h=unfix?Math.max(ih,chromeH):chromeH;}else{h=unfix?Math.max(ih,vh||0):(inset&&vh?vh:ih);}h=Math.max(1,h);var ot=inset&&v?v.offsetTop||0:0;var ol=inset&&v?v.offsetLeft||0:0;r.style.setProperty(${heightVar},h+"px");r.style.setProperty(${widthVar},w+"px");r.style.setProperty(${offsetTopVar},ot+"px");r.style.setProperty(${offsetLeftVar},ol+"px");r.style.setProperty(${layoutWidthVar},w+"px");r.setAttribute(${layoutAttr},w>=${wideMin}?"wide":"narrow");if(w<${compactMax})r.setAttribute(${compactAttr},"1");else r.removeAttribute(${compactAttr});if(unfix)r.setAttribute(${cameraAttr},"1");else r.removeAttribute(${cameraAttr});if(desktop)r.setAttribute(${desktopAttr},"1");else r.removeAttribute(${desktopAttr});r.removeAttribute(${pageAttr});r.removeAttribute(${zoomAttr});}s();window.addEventListener("resize",s);window.addEventListener("orientationchange",s);window.addEventListener("pageshow",s);if(window.visualViewport){window.visualViewport.addEventListener("resize",s);window.visualViewport.addEventListener("scroll",s);}try{history.scrollRestoration="manual";}catch(e){}}catch(e){}})();`;
}
