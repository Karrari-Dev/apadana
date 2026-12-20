"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown } from "lucide-react";
import { DialogPortalContainerContext } from "@/components/ui/dialog";
import { dropdownMenuLayout, readMenuViewport, triggerRectForFixed } from "@/lib/dropdown-menu-box";
import { cn } from "@/lib/utils";

type GroupContext = {
  openId: string | null;
  setOpenId: (id: string | null) => void;
};

const DropdownSelectGroupContext = createContext<GroupContext | null>(null);

export function DropdownSelectGroup({ children }: { children: ReactNode }) {
  const [openId, setOpenId] = useState<string | null>(null);
  return (
    <DropdownSelectGroupContext.Provider value={{ openId, setOpenId }}>
      {children}
    </DropdownSelectGroupContext.Provider>
  );
}

export const DialogSelectGroup = DropdownSelectGroup;

export type DropdownSelectOption<T extends string> = {
  value: T;
  label: ReactNode;
  disabled?: boolean;
};

const HIDDEN_PORTAL_MENU: CSSProperties = {
  position: "fixed",
  top: 0,
  left: 0,
  width: 0,
  minWidth: 0,
  maxWidth: 0,
  height: 0,
  maxHeight: 0,
  overflow: "hidden",
  visibility: "hidden",
  pointerEvents: "none",
  margin: 0,
};

function eventHitsNode(node: Node | null, event: Event): boolean {
  if (!node) return false;
  const path = typeof event.composedPath === "function" ? event.composedPath() : [];
  if (path.length > 0) return path.includes(node);
  const target = event.target;
  return target instanceof Node && node.contains(target);
}

type DropdownSelectProps<T extends string> = {
  value: T;
  onValueChange: (value: T) => void;
  options: readonly DropdownSelectOption<T>[];
  className?: string;
  id?: string;
  disabled?: boolean;
  portalled?: boolean;
  "aria-label"?: string;
};

export function DropdownSelect<T extends string>({
  value,
  onValueChange,
  options,
  className,
  id,
  disabled = false,
  portalled = true,
  "aria-label": ariaLabel,
}: DropdownSelectProps<T>) {
  const selectId = useId();
  const dialogContainer = useContext(DialogPortalContainerContext);
  const inDialog = Boolean(dialogContainer);
  const group = useContext(DropdownSelectGroupContext);
  const [localOpen, setLocalOpen] = useState(false);
  const [pointerFocus, setPointerFocus] = useState(false);
  const rootRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLUListElement>(null);
  const open = group ? group.openId === selectId : localOpen;
  const selected = options.find((option) => option.value === value);
  const selectedIndex = Math.max(0, options.findIndex((option) => option.value === value));
  const [highlightedIndex, setHighlightedIndex] = useState(selectedIndex);
  const [menuStyle, setMenuStyle] = useState<CSSProperties>(HIDDEN_PORTAL_MENU);

  const portalToDialog = Boolean(dialogContainer);
  const portalToBody = !inDialog && portalled && typeof document !== "undefined";
  const portalTarget = portalToDialog
    ? dialogContainer
    : portalToBody
      ? document.body
      : null;
  const menuPortaled = Boolean(portalTarget);

  const setOpenState = useCallback(
    (next: boolean) => {
      if (group) {
        group.setOpenId(next ? selectId : null);
        return;
      }
      setLocalOpen(next);
    },
    [group, selectId],
  );

  const pick = useCallback(
    (next: T) => {
      onValueChange(next);
      setOpenState(false);
      triggerRef.current?.focus({ preventScroll: true });
    },
    [onValueChange, setOpenState],
  );

  const updateMenuPosition = useCallback(() => {
    const trigger = triggerRef.current;
    if (!trigger) return;
    const rect = trigger.getBoundingClientRect();
    const visual = window.visualViewport;
    const view = readMenuViewport(visual, window);
    const box = dropdownMenuLayout(triggerRectForFixed(rect, visual), view);
    const presentation = window.getComputedStyle(trigger);
    const inheritedTokens: Record<string, string> = {};
    for (const property of [
      "--panel-surface", "--panel-text", "--panel-muted", "--panel-icon-accent",
      "--foreground", "--muted-foreground", "--neo-text-override",
      "--neo-muted-override", "--neo-accent-override", "--neo-accent-2-override",
      "--neo-on-accent-override",
    ]) {
      const resolved = presentation.getPropertyValue(property);
      if (resolved) inheritedTokens[property] = resolved;
    }

    setMenuStyle({
      ...inheritedTokens,
      color: presentation.color,
      fontFamily: presentation.fontFamily,
      direction: presentation.direction as CSSProperties["direction"],
      position: "fixed",
      top: box.openUp && box.bottom != null ? "auto" : box.top,
      bottom: box.openUp && box.bottom != null ? box.bottom : "auto",
      left: box.left,
      minWidth: box.minWidth,
      width: "max-content",
      maxWidth: box.maxWidth,
      right: "auto",
      maxHeight: box.maxHeight,
      overflowY: "auto",
      zIndex: inDialog ? 70 : 200,
      visibility: "visible",
      pointerEvents: "auto",
    });
  }, [inDialog]);

  useLayoutEffect(() => {
    if (!open || !menuPortaled) {
      setMenuStyle(HIDDEN_PORTAL_MENU);
      return;
    }
    updateMenuPosition();
    const menu = menuRef.current;
    let raf = 0;
    raf = requestAnimationFrame(() => {
      updateMenuPosition();
    });
    const ro =
      menu && typeof ResizeObserver !== "undefined"
        ? new ResizeObserver(() => updateMenuPosition())
        : null;
    if (menu && ro) {
      ro.observe(menu);
    }
    const onScroll = (event: Event) => {
      const target = event.target;
      if (menuRef.current && target instanceof Node && menuRef.current.contains(target)) {
        return;
      }
      updateMenuPosition();
    };
    window.addEventListener("resize", updateMenuPosition);
    window.addEventListener("scroll", onScroll, true);
    window.visualViewport?.addEventListener("resize", updateMenuPosition);
    return () => {
      cancelAnimationFrame(raf);
      ro?.disconnect();
      window.removeEventListener("resize", updateMenuPosition);
      window.removeEventListener("scroll", onScroll, true);
      window.visualViewport?.removeEventListener("resize", updateMenuPosition);
    };
  }, [open, menuPortaled, updateMenuPosition, options.length]);

  useEffect(() => {
    if (!open) return;
    setHighlightedIndex(selectedIndex);
    const frame = requestAnimationFrame(() => {
      if (inDialog || menuPortaled) triggerRef.current?.focus({ preventScroll: true });
      else menuRef.current?.focus({ preventScroll: true });
    });
    return () => cancelAnimationFrame(frame);
  }, [open, selectedIndex, inDialog, menuPortaled]);

  useEffect(() => {
    if (highlightedIndex < options.length) return;
    setHighlightedIndex(Math.max(0, options.length - 1));
  }, [highlightedIndex, options.length]);

  useEffect(() => {
    if (!open) return;
    const menu = menuRef.current;
    const option = menu?.querySelector(`[data-option-index="${highlightedIndex}"]`);
    if (menu && option instanceof HTMLElement) {
      const item = option.getBoundingClientRect();
      const bounds = menu.getBoundingClientRect();
      if (item.top < bounds.top) menu.scrollTop -= bounds.top - item.top;
      else if (item.bottom > bounds.bottom) menu.scrollTop += item.bottom - bounds.bottom;
    }
  }, [highlightedIndex, open]);

  const moveHighlight = useCallback(
    (delta: number) => {
      if (options.length === 0) return;
      setHighlightedIndex((current) => {
        for (let step = 1; step <= options.length; step++) {
          const idx = (current + delta * step + options.length * step) % options.length;
          if (!options[idx]?.disabled) return idx;
        }
        return current;
      });
    },
    [options],
  );

  const onMenuKeyDown = useCallback(
    (event: ReactKeyboardEvent<HTMLElement>) => {
      setPointerFocus(false);
      if (event.key === "ArrowDown") {
        event.preventDefault();
        if (!open) {
          setOpenState(true);
          return;
        }
        moveHighlight(1);
        return;
      }
      if (event.key === "ArrowUp") {
        event.preventDefault();
        if (!open) {
          setOpenState(true);
          return;
        }
        moveHighlight(-1);
        return;
      }
      if (!open) return;
      if (event.key === "Home") {
        event.preventDefault();
        const first = options.findIndex((o) => !o.disabled);
        if (first >= 0) setHighlightedIndex(first);
        return;
      }
      if (event.key === "End") {
        event.preventDefault();
        for (let i = options.length - 1; i >= 0; i--) {
          if (!options[i]?.disabled) {
            setHighlightedIndex(i);
            break;
          }
        }
        return;
      }
      if (event.key === "Enter" || event.key === " ") {
        const option = options[highlightedIndex];
        if (!option || option.disabled) return;
        event.preventDefault();
        pick(option.value);
      }
    },
    [highlightedIndex, moveHighlight, open, options, pick, setOpenState],
  );

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key !== "Escape") return;
      setPointerFocus(false);
      event.preventDefault();
      event.stopPropagation();
      setOpenState(false);
      triggerRef.current?.focus();
    };
    const onPointerDownOutside = (event: PointerEvent) => {
      if (eventHitsNode(rootRef.current, event)) return;
      if (eventHitsNode(menuRef.current, event)) return;
      setPointerFocus(true);
      setOpenState(false);
    };
    const onFocusIn = (event: FocusEvent) => {
      if (eventHitsNode(rootRef.current, event)) return;
      if (eventHitsNode(menuRef.current, event)) return;
      setOpenState(false);
    };
    document.addEventListener("keydown", onKeyDown, true);
    document.addEventListener("pointerdown", onPointerDownOutside);
    document.addEventListener("focusin", onFocusIn);
    return () => {
      document.removeEventListener("keydown", onKeyDown, true);
      document.removeEventListener("pointerdown", onPointerDownOutside);
      document.removeEventListener("focusin", onFocusIn);
    };
  }, [open, setOpenState]);

  const menu = (
    <ul
      ref={menuRef}
      id={`${selectId}-listbox`}
      role="listbox"
      tabIndex={-1}
      aria-activedescendant={
        options[highlightedIndex] ? `${selectId}-option-${options[highlightedIndex].value}` : undefined
      }
      data-dropdown-select-menu=""
      onKeyDown={onMenuKeyDown}
      onWheel={(event) => event.stopPropagation()}
      onTouchMove={(event) => event.stopPropagation()}
      className={cn(
        "apd-neo-tokens overflow-y-auto overscroll-contain rounded-[14px] glass-popover glass-menu p-1.5 pb-2 text-foreground outline-none touch-pan-y [scroll-padding-block-end:0.5rem]",
        menuPortaled
          ? ""
          : cn(
              "absolute start-0 top-[calc(100%+0.25rem)] max-h-72 min-w-full w-max",
              inDialog ? "z-[100]" : "z-[200]",
            ),
      )}
      style={menuPortaled ? menuStyle : undefined}
    >
      {options.map((option, index) => (
        <li key={option.value} role="presentation">
          <button
            type="button"
            id={`${selectId}-option-${option.value}`}
            role="option"
            disabled={Boolean(option.disabled)}
            aria-disabled={option.disabled || undefined}
            data-option-index={index}
            data-highlighted={!option.disabled && index === highlightedIndex ? "" : undefined}
            aria-selected={option.value === value}
            className={cn(
              "relative flex w-full min-h-11 min-w-0 cursor-default select-none items-center rounded-md py-3 ps-8 pe-2 text-start text-sm outline-none touch-pan-y",
              option.disabled
                ? "cursor-not-allowed opacity-50"
                : "hover:bg-[var(--hl)] focus:bg-[var(--hl)] active:bg-[var(--hl)]",
              !option.disabled && index === highlightedIndex && "bg-[var(--hl)]",
            )}
            onMouseEnter={() => {
              if (!option.disabled) setHighlightedIndex(index);
            }}
            onPointerDown={() => setPointerFocus(true)}
            onMouseDown={(event) => event.preventDefault()}
            onClick={() => {
              if (!option.disabled) pick(option.value);
            }}
          >
            {option.value === value ? (
              <span className="absolute start-2 flex h-3.5 w-3.5 items-center justify-center">
                <Check className="h-4 w-4" />
              </span>
            ) : null}
            <span className="min-w-0 flex-1 whitespace-nowrap">{option.label}</span>
          </button>
        </li>
      ))}
    </ul>
  );

  return (
    <div ref={rootRef} data-dropdown-select-root="" className={cn("relative min-w-0 w-full", open && "z-[200]", className)}>
      <button
        ref={triggerRef}
        id={id}
        type="button"
        role="combobox"
        data-dropdown-select-trigger=""
        data-dropdown-pointer-focus={pointerFocus || undefined}
        aria-label={ariaLabel}
        aria-expanded={open}
        aria-haspopup="listbox"
        aria-controls={open ? `${selectId}-listbox` : undefined}
        aria-activedescendant={open && options[highlightedIndex] ? `${selectId}-option-${options[highlightedIndex].value}` : undefined}
        disabled={disabled}
        className={cn(
          "liquid-field flex h-11 w-full min-w-0 items-center justify-between gap-2 px-[15px] py-2 text-base text-foreground touch-manipulation sm:text-sm",
          "focus:outline-none",
          "disabled:cursor-not-allowed disabled:opacity-50",
          open && "border-accent",
        )}
        onKeyDown={onMenuKeyDown}
        onPointerDown={() => setPointerFocus(true)}
        onBlur={() => setPointerFocus(false)}
        onClick={() => {
          if (disabled) return;
          setOpenState(!open);
        }}
      >
        <span className="min-w-0 flex-1 truncate whitespace-nowrap text-start">
          {selected?.label ?? value}
        </span>
        <ChevronDown className="h-4 w-4 shrink-0 opacity-50" />
      </button>
      {open && menuPortaled && portalTarget
        ? createPortal(menu, portalTarget)
        : open
          ? menu
          : null}
    </div>
  );
}

export const DialogSelect = DropdownSelect;
