"use client";

import { useEffect, useRef, useState } from "react";
import { X } from "lucide-react";
import { ResellerQuotaBanner } from "@/components/resellers/reseller-quota-banner";
import { AuthFooter } from "@/components/auth/auth-footer";
import { ApadanaLogo } from "@/components/brand/apadana-logo";
import { groupedVisibleNavItems } from "@/components/layout/nav-items";
import { SidebarNavigation, type SidebarGroups } from "@/components/layout/sidebar-navigation";
import { PanelNavLink } from "@/components/navigation/panel-nav-link";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { useI18n } from "@/components/providers/i18n-provider";
import { useInternalPathname } from "@/components/providers/panel-prefix-provider";
import type { NavAlerts } from "@/lib/nav-alerts";
import { panelLatinFont } from "@/lib/panel-typography";
import styles from "./sidebar.module.css";

interface MobileNavDrawerProps {
  open: boolean;
  onClose: () => void;
  alerts: NavAlerts;
}

export function MobileNavDrawer({ open, onClose, alerts, internalPathOverride }: MobileNavDrawerProps & { internalPathOverride?: string }) {
  const routePath = useInternalPathname();
  const internalPath = internalPathOverride ?? routePath;
  const session = useAdminSession();
  const groups = groupedVisibleNavItems(session?.permissions, session?.role);

  return <MobileNavDrawerView open={open} onClose={onClose} alerts={alerts} groups={groups} internalPath={internalPath} quota={session?.role === "reseller" && open ? <ResellerQuotaBanner /> : null} />;
}

export function MobileNavDrawerView({ open, onClose, alerts, groups, internalPath, quota }: MobileNavDrawerProps & {
  groups: SidebarGroups;
  internalPath: string;
  quota?: React.ReactNode;
}) {
  const { t } = useI18n();
  const panelRef = useRef<HTMLElement>(null);
  const [present, setPresent] = useState(open);
  const [entered, setEntered] = useState(false);
  const closeRef = useRef(onClose);
  useEffect(() => { closeRef.current = onClose; }, [onClose]);

  useEffect(() => {
    let frame = 0;
    let nextFrame = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    if (open) {
      setPresent(true);
      frame = requestAnimationFrame(() => {
        nextFrame = requestAnimationFrame(() => setEntered(true));
      });
    } else if (present) {
      setEntered(false);
      const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      timer = setTimeout(() => setPresent(false), reducedMotion ? 0 : 300);
    }
    return () => {
      cancelAnimationFrame(frame);
      cancelAnimationFrame(nextFrame);
      clearTimeout(timer);
    };
  }, [open, present]);

  useEffect(() => {
    if (!open || !present) return;
    const main = document.getElementById("main-content");
    const previous = main?.style.overflow ?? "";
    const previousInert = main?.inert ?? false;
    const previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    if (main) { main.style.overflow = "hidden"; main.inert = true; }
    const focusable = () => Array.from(panelRef.current?.querySelectorAll<HTMLElement>(
      'a[href], button:not([disabled]), [tabindex="0"]',
    ) ?? []).filter((element) => element.getClientRects().length > 0);
    focusable()[0]?.focus({ preventScroll: true });
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") { event.preventDefault(); closeRef.current(); }
      if (event.key === "Tab") {
        const targets = focusable();
        const first = targets[0];
        const last = targets.at(-1);
        if (event.shiftKey && (document.activeElement === first || !panelRef.current?.contains(document.activeElement))) {
          event.preventDefault(); last?.focus();
        } else if (!event.shiftKey && (document.activeElement === last || !panelRef.current?.contains(document.activeElement))) {
          event.preventDefault(); first?.focus();
        }
      }
    };
    document.addEventListener("keydown", onKeyDown);
    const layoutObserver = new MutationObserver(() => {
      if (document.documentElement.dataset.appLayout === "wide") closeRef.current();
    });
    layoutObserver.observe(document.documentElement, { attributes: true, attributeFilter: ["data-app-layout"] });
    return () => {
      if (main) { main.style.overflow = previous; main.inert = previousInert; }
      document.removeEventListener("keydown", onKeyDown);
      layoutObserver.disconnect();
      previousFocus?.focus({ preventScroll: true });
    };
  }, [open, present]);

  if (!present) return null;

  return (
    <div className={`app-mobile-nav fixed inset-0 z-50 ${styles.mobileOverlay}`} role="dialog" aria-modal={open || undefined} aria-hidden={!open || undefined} inert={!open} aria-label={t("common.openMenu")} data-state={open && entered ? "open" : "closed"} data-mobile-sidebar-redesign>
      <button
        type="button"
        className={styles.backdrop}
        aria-label={t("common.closeMenu")}
        onClick={onClose}
      />
      <aside ref={panelRef} className={`apd-neo-tokens ${styles.surface} ${styles.mobilePanel} ${panelLatinFont.variable}`}>
        <div className={styles.topRow}>
          <PanelNavLink
            href={groups[0]?.items[0]?.href ?? "/users"}
            className={styles.brand}
            aria-label="APADANA overview home"
            onClick={onClose}
          >
            <div className={styles.brandMark}><ApadanaLogo size="sm" /></div>
            <div className={styles.brandText}>
              <p className={styles.brandName}>APADANA</p>
              <p className={styles.brandSubtitle}>Multi-Protocol VPN</p>
            </div>
          </PanelNavLink>
          <button type="button" className={styles.toggle} onClick={onClose} aria-label={t("common.closeMenu")}>
            <X className="h-4 w-4" />
          </button>
        </div>
        <SidebarNavigation groups={groups} internalPath={internalPath} alerts={alerts} onNavigate={onClose} />
        <div className={styles.mobileFooter}>
          {quota}
          <AuthFooter compact />
        </div>
      </aside>
    </div>
  );
}
