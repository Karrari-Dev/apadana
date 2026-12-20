export const DROPDOWN_MENU_CAP_PX = 280;
export const DROPDOWN_MENU_MIN_PX = 120;
export const DROPDOWN_MENU_GAP_PX = 4;
export const DROPDOWN_MENU_EDGE_PAD_PX = 8;
export const DROPDOWN_MENU_FLIP_BELOW_PX = 160;

export type DropdownTriggerBox = {
  top: number;
  left: number;
  bottom: number;
  right: number;
  width: number;
  height: number;
};

export type DropdownViewBox = {
  top: number;
  left: number;
  width: number;
  height: number;
};

export type DropdownMenuLayout = {
  top: number;
  bottom: number | null;
  left: number;
  minWidth: number;
  maxWidth: number;
  maxHeight: number;
  openUp: boolean;
};

export function readMenuViewport(
  visual?: { offsetTop: number; offsetLeft: number; width: number; height: number } | null,
  win?: { innerWidth: number; innerHeight: number },
): DropdownViewBox {
  if (visual && visual.width >= 1 && visual.height >= 1) {
    return {
      top: 0,
      left: 0,
      width: visual.width,
      height: visual.height,
    };
  }
  return {
    top: 0,
    left: 0,
    width: Math.max(1, win?.innerWidth ?? 1),
    height: Math.max(1, win?.innerHeight ?? 1),
  };
}

export function triggerRectForFixed(
  rect: DropdownTriggerBox,
  visual?: { offsetTop: number; offsetLeft: number; width: number; height: number } | null,
): DropdownTriggerBox {
  const ox = visual && visual.width >= 1 ? visual.offsetLeft : 0;
  const oy = visual && visual.height >= 1 ? visual.offsetTop : 0;
  return {
    top: rect.top - oy,
    left: rect.left - ox,
    bottom: rect.bottom - oy,
    right: rect.right - ox,
    width: rect.width,
    height: rect.height,
  };
}

export function dropdownMenuLayout(
  trigger: DropdownTriggerBox,
  view: DropdownViewBox,
): DropdownMenuLayout {
  const viewBottom = view.top + view.height;
  const viewRight = view.left + view.width;
  const spaceBelow = viewBottom - trigger.bottom - DROPDOWN_MENU_EDGE_PAD_PX;
  const spaceAbove = trigger.top - view.top - DROPDOWN_MENU_EDGE_PAD_PX;
  const openUp = spaceBelow < DROPDOWN_MENU_FLIP_BELOW_PX && spaceAbove > spaceBelow;
  const maxHeight = Math.min(
    DROPDOWN_MENU_CAP_PX,
    Math.max(DROPDOWN_MENU_MIN_PX, (openUp ? spaceAbove : spaceBelow) - DROPDOWN_MENU_GAP_PX),
  );
  const minWidth = Math.max(0, trigger.width);
  const left = Math.min(
    Math.max(view.left + DROPDOWN_MENU_EDGE_PAD_PX, trigger.left),
    Math.max(view.left + DROPDOWN_MENU_EDGE_PAD_PX, viewRight - minWidth - DROPDOWN_MENU_EDGE_PAD_PX),
  );
  const maxWidth = Math.max(minWidth, viewRight - left - DROPDOWN_MENU_EDGE_PAD_PX);
  const top = openUp
    ? Math.max(view.top + DROPDOWN_MENU_EDGE_PAD_PX, trigger.top - DROPDOWN_MENU_GAP_PX - maxHeight)
    : trigger.bottom + DROPDOWN_MENU_GAP_PX;
  const bottom = openUp
    ? Math.max(DROPDOWN_MENU_EDGE_PAD_PX, viewBottom - trigger.top + DROPDOWN_MENU_GAP_PX)
    : null;
  return { top, bottom, left, minWidth, maxWidth, maxHeight, openUp };
}
