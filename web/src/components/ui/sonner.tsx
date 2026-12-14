"use client";

import { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Toaster as Sonner } from "sonner";
import { useTheme } from "next-themes";
import { useI18n } from "@/components/providers/i18n-provider";
import styles from "./sonner.module.css";

export function Toaster() {
  const { locale } = useI18n();
  const { resolvedTheme } = useTheme();
  const [mounted, setMounted] = useState(false);

  useEffect(() => {
    setMounted(true);
  }, []);

  if (!mounted) return null;

  return createPortal(
    <div className={`toaster-layer apd-neo-tokens ${styles.layer}`}>
      <Sonner
        theme={resolvedTheme === "dark" ? "dark" : "light"}
        position={locale === "fa" ? "top-left" : "top-right"}
        dir={locale === "fa" ? "rtl" : "ltr"}
        offset={16}
        mobileOffset={12}
        className="toaster"
        style={{ zIndex: 10000 }}
        toastOptions={{
          classNames: {
            toast: styles.toast,
            title: styles.title,
            description: styles.description,
          },
        }}
        richColors
        closeButton
      />
    </div>,
    document.body,
  );
}
