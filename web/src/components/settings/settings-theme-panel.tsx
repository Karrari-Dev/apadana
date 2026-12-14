"use client";

import { useEffect, useState } from "react";
import { useTheme } from "next-themes";
import { toast } from "sonner";
import {
  readAccent2Color,
  readAccentColor,
  readMutedTextColor,
  readPrimaryTextColor,
  writeAccent2Color,
  writeAccentColor,
  writeMutedTextColor,
  writePrimaryTextColor,
  type ThemeMode,
} from "@/components/providers/theme-fx";
import {
  resetThemeOnPanel,
  setThemePersistErrorHandler,
  syncThemeFromServer,
} from "@/components/providers/theme-sync";
import { useI18n } from "@/components/providers/i18n-provider";
import { cn } from "@/lib/utils";
import shellStyles from "@/components/layout/panel-shell.module.css";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { SettingsSubAppearancePanel } from "@/components/settings/settings-sub-appearance-panel";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";

const PRIMARY_PRESETS = [
  { label: "Default", value: null },
  { label: "Ink", value: "#1a2130" },
  { label: "Navy", value: "#1e3a5f" },
  { label: "White", value: "#ffffff" },
  { label: "Cream", value: "#f5f0e8" },
] as const;

const MUTED_PRESETS = [
  { label: "Default", value: null },
  { label: "Gray", value: "#5a6779" },
  { label: "Slate", value: "#64748b" },
  { label: "Dark", value: "#374151" },
  { label: "Silver", value: "#cbd5e1" },
  { label: "White", value: "#e2e8f0" },
] as const;

const ACCENT_PRESETS = [
  { label: "Default", value: null },
  { label: "Blue", value: "#2e6ff2" },
  { label: "Indigo", value: "#6366f1" },
  { label: "Purple", value: "#7c5cf5" },
  { label: "Teal", value: "#06b6d4" },
  { label: "Green", value: "#12b76a" },
  { label: "Orange", value: "#f79009" },
  { label: "Rose", value: "#f04438" },
  { label: "White", value: "#ffffff" },
  { label: "Cream", value: "#f5f0e8" },
] as const;

type Preset = { label: string; value: string | null };

function SwatchRow({
  presets,
  value,
  customColor,
  onSelect,
  onCustom,
  pickerId,
}: {
  presets: readonly Preset[];
  value: string | null;
  customColor: string;
  onSelect: (v: string | null) => void;
  onCustom: (v: string) => void;
  pickerId: string;
}) {
  const isPreset = value === null || presets.some((p) => p.value === value);
  return (
    <div className="flex flex-wrap items-center gap-2">
      {presets.map((p) => (
        <button
          key={p.label}
          type="button"
          title={p.label}
          onClick={() => onSelect(p.value)}
          className={cn(
            "h-8 w-8 rounded-full border-2 transition-transform hover:scale-110 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:h-7 sm:w-7",
            value === p.value ? "border-foreground scale-110" : "border-[var(--field-bd)]",
          )}
          style={{
            background: p.value ?? "linear-gradient(135deg,#eef2f8,#c8d8f0)",
            boxShadow: p.value ? undefined : "inset 0 0 0 1px hsl(220 25% 48% / .30)",
          }}
        />
      ))}
      <label
        htmlFor={pickerId}
        title="Custom"
        className={cn(
          "relative h-8 w-8 cursor-pointer overflow-hidden rounded-full border-2 transition-transform hover:scale-110 sm:h-7 sm:w-7",
          !isPreset ? "border-foreground scale-110" : "border-[var(--field-bd)]",
        )}
        style={{
          background: !isPreset
            ? (value ?? customColor)
            : "conic-gradient(red,yellow,lime,cyan,blue,magenta,red)",
        }}
      >
        <input
          id={pickerId}
          type="color"
          value={!isPreset ? (value ?? customColor) : customColor}
          className="absolute inset-0 h-full w-full cursor-pointer opacity-0"
          onChange={(e) => onCustom(e.target.value)}
        />
      </label>
    </div>
  );
}

export function SettingsThemePanel({ scope = "admin" }: { scope?: "admin" | "reseller" }) {
  const { t } = useI18n();
  const { resolvedTheme } = useTheme();
  const [ready, setReady] = useState(false);
  const [synced, setSynced] = useState(false);
  const [mode, setMode] = useState<ThemeMode>("light");
  const [primaryColor, setPrimaryColor] = useState<string | null>(null);
  const [mutedColor, setMutedColor] = useState<string | null>(null);
  const [accentColor, setAccentColor] = useState<string | null>(null);
  const [accent2Color, setAccent2Color] = useState<string | null>(null);
  const [customPrimaryPick, setCustomPrimaryPick] = useState("#1a2130");
  const [customMutedPick, setCustomMutedPick] = useState("#5a6779");
  const [customAccentPick, setCustomAccentPick] = useState("#2e6ff2");
  const [customAccent2Pick, setCustomAccent2Pick] = useState("#7c5cf5");
  const [resetOpen, setResetOpen] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [themeSurface, setThemeSurface] = useState("panel");


  useEffect(() => {
    let active = true;
    void syncThemeFromServer()
      .catch(() => undefined)
      .finally(() => {
        if (!active) return;
        setSynced(true);
        setReady(true);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    setThemePersistErrorHandler(() => {
      toast.error(t("settings.themePersistFailed"));
    });
    return () => setThemePersistErrorHandler(null);
  }, [t]);
  useEffect(() => {
    if (!resolvedTheme || !synced) return;
    const next: ThemeMode = resolvedTheme === "dark" ? "dark" : "light";
    setMode(next);
    setPrimaryColor(readPrimaryTextColor(next));
    setMutedColor(readMutedTextColor(next));
    setAccentColor(readAccentColor(next));
    setAccent2Color(readAccent2Color(next));
  }, [resolvedTheme, synced]);

  function syncPanelFromStorage(nextMode: ThemeMode) {
    setPrimaryColor(readPrimaryTextColor(nextMode));
    setMutedColor(readMutedTextColor(nextMode));
    setAccentColor(readAccentColor(nextMode));
    setAccent2Color(readAccent2Color(nextMode));
  }

  async function onResetAll() {
    setResetting(true);
    try {
      await resetThemeOnPanel();
      syncPanelFromStorage(mode);
      setResetOpen(false);
      toast.success(t("settings.themeResetAllDone"));
    } catch {
      toast.error(t("settings.themePersistFailed"));
    } finally {
      setResetting(false);
    }
  }

  return (
    <Tabs
      value={themeSurface}
      onValueChange={setThemeSurface}
    >
      <TabsList className="flex h-auto w-full flex-wrap gap-1">
        <TabsTrigger value="panel">{t("settings.themePanelTab")}</TabsTrigger>
        <TabsTrigger value="subscription">{t("settings.themeSubTab")}</TabsTrigger>
      </TabsList>
      <TabsContent value="panel" className="mt-4">
    <div className="min-w-0 space-y-4">
      <p className="text-sm text-muted-foreground">
        {scope === "reseller" ? t("settings.themeHintReseller") : t("settings.themeHint")}
      </p>



      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.textPrimary")}</CardTitle>
          <CardDescription>{t("settings.textPrimaryHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-base font-semibold text-foreground">{t("settings.textPrimarySample")}</p>
          <SwatchRow
            presets={PRIMARY_PRESETS}
            value={primaryColor}
            customColor={customPrimaryPick}
            pickerId="primary-text-color-pick"
            onSelect={(v) => {
              setPrimaryColor(v);
              writePrimaryTextColor(mode, v);
            }}
            onCustom={(v) => {
              setCustomPrimaryPick(v);
              setPrimaryColor(v);
              writePrimaryTextColor(mode, v);
            }}
          />
          {primaryColor !== null && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs text-muted-foreground"
              onClick={() => {
                setPrimaryColor(null);
                writePrimaryTextColor(mode, null);
              }}
            >
              {t("settings.textColorReset")}
            </Button>
          )}
        </CardContent>
      </Card>

      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.textMuted")}</CardTitle>
          <CardDescription>{t("settings.textMutedHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <p className="text-xs text-muted-foreground">{t("settings.textMutedSample")}</p>
          <SwatchRow
            presets={MUTED_PRESETS}
            value={mutedColor}
            customColor={customMutedPick}
            pickerId="muted-text-color-pick"
            onSelect={(v) => {
              setMutedColor(v);
              writeMutedTextColor(mode, v);
            }}
            onCustom={(v) => {
              setCustomMutedPick(v);
              setMutedColor(v);
              writeMutedTextColor(mode, v);
            }}
          />
          {mutedColor !== null && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs text-muted-foreground"
              onClick={() => {
                setMutedColor(null);
                writeMutedTextColor(mode, null);
              }}
            >
              {t("settings.textColorReset")}
            </Button>
          )}
        </CardContent>
      </Card>

      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.accentColor")}</CardTitle>
          <CardDescription>{t("settings.accentColorHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <SwatchRow
            presets={ACCENT_PRESETS}
            value={accentColor}
            customColor={customAccentPick}
            pickerId="accent-color-pick"
            onSelect={(v) => {
              setAccentColor(v);
              writeAccentColor(mode, v);
            }}
            onCustom={(v) => {
              setCustomAccentPick(v);
              setAccentColor(v);
              writeAccentColor(mode, v);
            }}
          />
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" size="sm">
              {t("settings.accentColorSample")}
            </Button>
            <span className="text-sm font-medium text-accent-text">{t("settings.accentColorLinkSample")}</span>
          </div>
          {accentColor !== null && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs text-muted-foreground"
              onClick={() => {
                setAccentColor(null);
                writeAccentColor(mode, null);
              }}
            >
              {t("settings.accentColorReset")}
            </Button>
          )}
        </CardContent>
      </Card>

      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.accentGradient")}</CardTitle>
          <CardDescription>{t("settings.accentGradientHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <div
            className="h-9 w-full max-w-xs rounded-[10px] border border-[var(--field-bd)]"
            style={{ background: "linear-gradient(155deg, var(--panel-red), var(--panel-red-2))" }}
            aria-hidden
          />
          <SwatchRow
            presets={ACCENT_PRESETS}
            value={accent2Color}
            customColor={customAccent2Pick}
            pickerId="accent-2-color-pick"
            onSelect={(v) => {
              setAccent2Color(v);
              writeAccent2Color(mode, v);
            }}
            onCustom={(v) => {
              setCustomAccent2Pick(v);
              setAccent2Color(v);
              writeAccent2Color(mode, v);
            }}
          />
          {accent2Color !== null && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs text-muted-foreground"
              onClick={() => {
                setAccent2Color(null);
                writeAccent2Color(mode, null);
              }}
            >
              {t("settings.accentGradientReset")}
            </Button>
          )}
        </CardContent>
      </Card>



      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.themeResetAll")}</CardTitle>
          <CardDescription>
            {scope === "reseller" ? t("settings.themeResetAllHintReseller") : t("settings.themeResetAllHint")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button type="button" variant="outline" className="w-full sm:w-auto" disabled={!ready} onClick={() => setResetOpen(true)}>
            {t("settings.themeResetAll")}
          </Button>
        </CardContent>
      </Card>

      <AlertDialog open={resetOpen} onOpenChange={setResetOpen}>
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("settings.themeResetAll")}</AlertDialogTitle>
            <AlertDialogDescription>
              {scope === "reseller" ? t("settings.themeResetAllConfirmReseller") : t("settings.themeResetAllConfirm")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={resetting}>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={resetting}
              onClick={(event) => {
                event.preventDefault();
                void onResetAll();
              }}
            >
              {t("settings.themeResetAll")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
      </TabsContent>
      <TabsContent value="subscription" forceMount className="mt-4 data-[state=inactive]:hidden">
        <SettingsSubAppearancePanel
          scope={scope}
          section="theme"
          active={themeSurface === "subscription"}
        />
      </TabsContent>
    </Tabs>
  );
}
