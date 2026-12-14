import type { Metadata, Viewport } from "next";
import { Inter, Vazirmatn } from "next/font/google";
import { AppShellGate } from "@/components/layout/app-shell-gate";
import { I18nProvider } from "@/components/providers/i18n-provider";
import { DisplayTimeProvider } from "@/components/providers/display-time-provider";
import { ThemeProvider } from "@/components/providers/theme-provider";
import { PanelPrefixProvider } from "@/components/providers/panel-prefix-provider";
import { QueryProvider } from "@/components/providers/query-provider";
import { ChunkReloadGuard } from "@/components/providers/chunk-reload-guard";
import { UiModeBootstrap } from "@/components/providers/ui-mode-bootstrap";
import { LocaleBootstrap } from "@/components/providers/locale-bootstrap";
import { PanelPreferencesBootstrap } from "@/components/providers/panel-preferences-bootstrap";
import { ViewportLockBootstrap } from "@/components/providers/viewport-lock-bootstrap";
import { ViewportLock } from "@/components/layout/viewport-lock";
import { ThemeFxProvider } from "@/components/providers/theme-fx-provider";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { panelLatinFont } from "@/lib/panel-typography";
import "./globals.css";
import "./neumorphic-tokens.css";

const inter = Inter({
  subsets: ["latin"],
  variable: "--font-inter",
});

const vazirmatn = Vazirmatn({
  subsets: ["arabic", "latin"],
  variable: "--font-vazirmatn",
});

const IS_SUB_UI = process.env.APADANA_UI_MODE === "subscription";

export const viewport: Viewport = {
  width: "device-width",
  initialScale: 1,
  minimumScale: 0.25,
  maximumScale: 5,
  userScalable: true,
  viewportFit: "cover",
};

const SUB_PAGE_META = {
  title: "Subscription",
  description: "Customer subscription portal",
  referrer: "no-referrer" as const,
  robots: {
    index: false,
    follow: false,
    nocache: true,
    googleBot: { index: false, follow: false, noimageindex: true },
  },
};

export const metadata: Metadata = IS_SUB_UI
  ? SUB_PAGE_META
  : {
      title: "APADANA — Admin Panel",
      description: "APADANA multi-protocol VPN admin panel",
      icons: {
        icon: [{ url: "/logo-favicon.png", type: "image/png" }],
        apple: "/logo-favicon.png",
      },
    };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" dir="ltr" suppressHydrationWarning>
      <body className={`${vazirmatn.variable} ${inter.variable} ${panelLatinFont.variable} font-sans`}>
        <UiModeBootstrap />
        <LocaleBootstrap />
        {IS_SUB_UI ? null : <PanelPreferencesBootstrap />}
        <ViewportLockBootstrap />
        <ChunkReloadGuard />
        <ThemeProvider
          attribute="class"
          defaultTheme="system"
          enableSystem
          storageKey={IS_SUB_UI ? "color-mode" : "apadana-theme"}
        >
          <ThemeFxProvider>
            <ViewportLock />
            <div className="app-frame">
              <TooltipProvider>
                <QueryProvider>
                  <I18nProvider>
                    <DisplayTimeProvider>
                      <PanelPrefixProvider>
                        <AppShellGate>{children}</AppShellGate>
                      </PanelPrefixProvider>
                    </DisplayTimeProvider>
                    <Toaster />
                  </I18nProvider>
                </QueryProvider>
              </TooltipProvider>
            </div>
          </ThemeFxProvider>
        </ThemeProvider>
      </body>
    </html>
  );
}
