"use client";

import { createContext, useCallback, useEffect, useRef, useState } from "react";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import { useMobileDialogViewport } from "@/lib/use-mobile-dialog-viewport";
import { cn } from "@/lib/utils";

export const DialogPortalContainerContext = createContext<HTMLElement | null>(null);

const OPEN_GUARD_MS = 300;

function isOverlayTarget(target: EventTarget | null): boolean {
  if (!(target instanceof Element)) return false;
  return Boolean(target.closest("[data-dialog-overlay]"));
}

export function Dialog({ ...props }: React.ComponentProps<typeof DialogPrimitive.Root>) {
  return <DialogPrimitive.Root {...props} />;
}

export function DialogTrigger({ ...props }: React.ComponentProps<typeof DialogPrimitive.Trigger>) {
  return <DialogPrimitive.Trigger {...props} />;
}

export function DialogContent({
  className,
  style,
  children,
  onPointerDownOutside,
  onInteractOutside,
  onFocusOutside,
  onFocusCapture,
  onEscapeKeyDown,
  onOpenAutoFocus,
  onCloseAutoFocus,
  initialFocus,
  ...props
}: React.ComponentProps<typeof DialogPrimitive.Content> & { initialFocus?: "content" }) {
  const { t } = useI18n();
  const openedAtRef = useRef(0);
  const openerRef = useRef<HTMLElement | null>(null);
  const [portalContainer, setPortalContainer] = useState<HTMLElement | null>(null);
  const setMenuLayerRef = useCallback((node: HTMLDivElement | null) => {
    setPortalContainer(node);
  }, []);
  const { viewportStyle, handleFocusCapture } = useMobileDialogViewport();

  useEffect(() => {
    openedAtRef.current = Date.now();
  }, []);

  function preventDismiss<T extends { preventDefault: () => void }>(
    event: T,
    handler?: (event: T) => void,
  ) {
    if (Date.now() - openedAtRef.current < OPEN_GUARD_MS) {
      event.preventDefault();
      return;
    }
    handler?.(event);
  }

  return (
    <DialogPrimitive.Portal>
      <DialogPrimitive.Overlay
        data-dialog-overlay=""
        className="fixed inset-0 z-50 bg-black/40"
      />
      <DialogPrimitive.Content
        {...props}
        style={viewportStyle ? { ...viewportStyle, ...style } : style}
        className={cn(
          "glass-popover fixed z-50 flex w-[calc(100%-1.5rem)] min-w-0 max-w-lg flex-col gap-4 overflow-x-hidden overflow-y-auto overscroll-contain rounded-[14px] p-4 duration-200 sm:p-6",
          "left-1/2 -translate-x-1/2",
          "top-[max(0.75rem,env(safe-area-inset-top,0px))] translate-y-0 sm:top-1/2 sm:-translate-y-1/2",
          "app-dialog-max-h",
          className,
        )}
        onFocusCapture={(event) => {
          handleFocusCapture(event);
          onFocusCapture?.(event);
        }}
        onOpenAutoFocus={(event) => {
          if (onOpenAutoFocus) {
            onOpenAutoFocus(event);
            return;
          }
          if (initialFocus === "content") {
            openerRef.current = document.activeElement instanceof HTMLElement
              ? document.activeElement : null;
            event.preventDefault();
            if (event.target instanceof HTMLElement) {
              event.target.focus({ preventScroll: true });
            }
          }
        }}
        onCloseAutoFocus={(event) => {
          if (onCloseAutoFocus) {
            onCloseAutoFocus(event);
            return;
          }
          if (initialFocus === "content" && openerRef.current?.isConnected) {
            event.preventDefault();
            openerRef.current.focus({ preventScroll: true });
          }
        }}
        onPointerDownOutside={(event) => {
          if (!isOverlayTarget(event.target)) {
            event.preventDefault();
            return;
          }
          preventDismiss(event, onPointerDownOutside);
        }}
        onInteractOutside={(event) => {
          event.preventDefault();
          onInteractOutside?.(event);
        }}
        onFocusOutside={(event) => {
          event.preventDefault();
          onFocusOutside?.(event);
        }}
        onEscapeKeyDown={(event) => {
          if (portalContainer?.querySelector('[data-dropdown-select-menu], [role="listbox"]')) {
            event.preventDefault();
            return;
          }
          onEscapeKeyDown?.(event);
        }}
      >
        <DialogPortalContainerContext.Provider value={portalContainer}>
          {children}
        </DialogPortalContainerContext.Provider>
        <DialogPrimitive.Close className="absolute end-2 top-2 flex h-10 w-10 items-center justify-center rounded-sm opacity-70 ring-offset-background transition-opacity hover:opacity-100 focus:outline-none focus:ring-2 focus:ring-ring sm:end-3 sm:top-3">
          <X className="h-4 w-4" />
          <span className="sr-only">{t("common.close")}</span>
        </DialogPrimitive.Close>
      </DialogPrimitive.Content>
      <div
        ref={setMenuLayerRef}
        data-dialog-menu-layer=""
        aria-live="off"
        className="pointer-events-none fixed inset-0 z-[70] [&>*]:pointer-events-auto"
      />
    </DialogPrimitive.Portal>
  );
}

export function DialogHeader({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div
      className={cn("flex min-w-0 flex-col gap-1.5 pe-8 text-center sm:text-start", className)}
      {...props}
    />
  );
}

export function DialogTitle({ className, ...props }: React.ComponentProps<typeof DialogPrimitive.Title>) {
  return (
    <DialogPrimitive.Title
      className={cn("text-lg font-semibold break-words", className)}
      {...props}
    />
  );
}

export function DialogDescription({
  className,
  ...props
}: React.ComponentProps<typeof DialogPrimitive.Description>) {
  return <DialogPrimitive.Description className={cn("break-words text-sm text-muted-foreground", className)} {...props} />;
}
