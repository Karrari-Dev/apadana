"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useTheme } from "next-themes";
import { toast } from "sonner";
import { useI18n } from "@/components/providers/i18n-provider";
import { useAdminSession } from "@/components/providers/admin-session-provider";
import { isHexColor } from "@/components/providers/theme-fx";
import { cn } from "@/lib/utils";
import { ApiError } from "@/lib/api/client";
import { resellersApi, settingsApi } from "@/lib/api/endpoints";
import { canWriteSettings } from "@/lib/permissions";
import { displayAppHref, telegramHref } from "@/lib/subscription-apps";
import {
  brandFieldIssues,
  hasBrandIssues,
  isValidAppUrl,
  type BrandFieldIssues,
} from "@/lib/sub-brand-validate";
import { ResellerSubAppVisibility } from "./reseller-sub-app-visibility";
import { ErrorState } from "@/components/enterprise/error-state";
import shellStyles from "@/components/layout/panel-shell.module.css";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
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
import type {
  AdminThemeColorPack,
  AdminThemePublic,
  AdminThemeUpdate,
  SubscriptionAppearanceAdminRead,
  SubscriptionAppearanceResellerRead,
  SubscriptionAppLinks,
  SubscriptionAppVisibility,
  SubscriptionBrandPublic,
} from "@/types/api";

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
type ThemeMode = "light" | "dark";
type Scope = "admin" | "reseller";
export type SubAppearanceSection = "theme" | "brand";
type ThemeSnap = {
  light: AdminThemeColorPack;
  dark: AdminThemeColorPack;
};

const MAX_EDGE = 1600;
const JPEG_QUALITY = 0.68;
const MAX_BYTES = 4 * 1024 * 1024;
const PROTOCOLS = ["openvpn", "wireguard", "anyconnect", "l2tp"] as const;
const PLATFORMS = ["ios", "android", "windows", "macos", "linux"] as const;

function emptyPack(): AdminThemeColorPack {
  return { textPrimary: null, textMuted: null, accent: null, accentGradient: null };
}

function compressImage(file: File): Promise<Blob> {
  return new Promise((resolve, reject) => {
    const img = new Image();
    const objectUrl = URL.createObjectURL(file);
    img.onload = () => {
      const scale = Math.min(1, MAX_EDGE / Math.max(img.width, img.height));
      const canvas = document.createElement("canvas");
      canvas.width = Math.max(1, Math.round(img.width * scale));
      canvas.height = Math.max(1, Math.round(img.height * scale));
      const ctx = canvas.getContext("2d");
      if (!ctx) {
        URL.revokeObjectURL(objectUrl);
        reject(new Error("canvas"));
        return;
      }
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      canvas.toBlob(
        (blob) => {
          URL.revokeObjectURL(objectUrl);
          if (!blob || blob.size > MAX_BYTES) {
            reject(new Error("too-large"));
            return;
          }
          resolve(blob);
        },
        "image/jpeg",
        JPEG_QUALITY,
      );
    };
    img.onerror = () => {
      URL.revokeObjectURL(objectUrl);
      reject(new Error("invalid"));
    };
    img.src = objectUrl;
  });
}

function isAlphaImage(file: File): boolean {
  const type = (file.type || "").toLowerCase();
  if (type === "image/png" || type === "image/webp") return true;
  return /\.(png|webp)$/i.test(file.name);
}

function prepareUploadImage(file: File, preserveAlpha: boolean): Promise<Blob> {
  if (preserveAlpha && file.size <= MAX_BYTES && isAlphaImage(file)) {
    return Promise.resolve(file);
  }
  return compressImage(file);
}

function SwatchRow({
  presets,
  value,
  customColor,
  onSelect,
  onCustom,
  pickerId,
  disabled,
}: {
  presets: readonly Preset[];
  value: string | null | undefined;
  customColor: string;
  onSelect: (v: string | null) => void;
  onCustom: (v: string) => void;
  pickerId: string;
  disabled?: boolean;
}) {
  const isPreset = value == null || presets.some((p) => p.value === value);
  return (
    <div className="flex flex-wrap items-center gap-2">
      {presets.map((p) => (
        <button
          key={p.label}
          type="button"
          title={p.label}
          disabled={disabled}
          onClick={() => onSelect(p.value)}
          className={cn(
            "h-8 w-8 rounded-full border-2 transition-transform hover:scale-110 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring sm:h-7 sm:w-7 disabled:cursor-not-allowed disabled:opacity-50",
            value === p.value ? "border-foreground scale-110" : "border-[var(--field-bd)]",
          )}
          style={{
            background: p.value ?? "linear-gradient(135deg,#eef2f8,#c8d8f0)",
          }}
        />
      ))}
      <label
        htmlFor={pickerId}
        title="Custom"
        className={cn(
          "relative h-8 w-8 overflow-hidden rounded-full border-2 sm:h-7 sm:w-7",
          disabled ? "cursor-not-allowed opacity-50" : "cursor-pointer hover:scale-110",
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
          disabled={disabled}
          value={!isPreset ? (value ?? customColor) : customColor}
          className="absolute inset-0 h-full w-full cursor-pointer opacity-0 disabled:cursor-not-allowed"
          onChange={(e) => onCustom(e.target.value)}
        />
      </label>
    </div>
  );
}

function brandSnapshot(row: SubscriptionBrandPublic) {
  return JSON.stringify({
    name: row.name,
    welcome_text: row.welcome_text,
    support_contact: row.support_contact,
    channel_url: row.channel_url,
  });
}

function themePayload(light: AdminThemeColorPack, dark: AdminThemeColorPack): AdminThemeUpdate {
  return { kind: "apadana-theme", version: 1, light, dark };
}

function themeSnapKey(snap: ThemeSnap): string {
  return JSON.stringify(snap);
}

function brandWrite(row: SubscriptionBrandPublic) {
  return {
    name: row.name,
    welcome_text: row.welcome_text,
    support_contact: row.support_contact,
    channel_url: row.channel_url,
  };
}

function cssHex(value: string | null | undefined): string | undefined {
  return value && isHexColor(value) ? value : undefined;
}

export function SettingsSubAppearancePanel({
  scope,
  active = true,
  section = "theme",
}: {
  scope: Scope;
  active?: boolean;
  section?: SubAppearanceSection;
}) {
  const { t } = useI18n();
  const session = useAdminSession();
  const canWrite = session?.role === "reseller" || canWriteSettings(session?.permissions);
  const { resolvedTheme } = useTheme();
  const mode: ThemeMode = resolvedTheme === "dark" ? "dark" : "light";
  const [ready, setReady] = useState(false);
  const [inherit, setInherit] = useState(true);
  const [light, setLight] = useState<AdminThemeColorPack>(emptyPack());
  const [dark, setDark] = useState<AdminThemeColorPack>(emptyPack());
  const [brand, setBrand] = useState<SubscriptionBrandPublic>({
    name: "",
    welcome_text: "",
    support_contact: "",
    channel_url: "",
    has_logo: false,
    logo_rev: "",
  });
  const [apps, setApps] = useState<SubscriptionAppLinks | null>(null);
  const [resellerAppVisibility, setResellerAppVisibility] = useState<SubscriptionAppVisibility | null>(null);
  const resellerAppVisibilityRef = useRef(resellerAppVisibility);
  resellerAppVisibilityRef.current = resellerAppVisibility;
  const [logoUrl, setLogoUrl] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [inheritBusy, setInheritBusy] = useState(false);
  const [resetOpen, setResetOpen] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [brandDirty, setBrandDirty] = useState(false);
  const [appsDirty, setAppsDirty] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [reloadToken, setReloadToken] = useState(0);
  const [fieldIssues, setFieldIssues] = useState<BrandFieldIssues>({});
  const [brandResetOpen, setBrandResetOpen] = useState(false);
  const [brandResetting, setBrandResetting] = useState(false);
  const logoRef = useRef<HTMLInputElement>(null);
  const themeStateRef = useRef<ThemeSnap>({
    light: emptyPack(),
    dark: emptyPack(),
  });
  const persistChain = useRef(Promise.resolve());
  const inheritRef = useRef(true);
  const inheritInflight = useRef(0);
  const savedBrandRef = useRef("");
  const brandRef = useRef(brand);
  brandRef.current = brand;
  const appsRef = useRef(apps);
  appsRef.current = apps;
  const themeLocked = !canWrite || inherit || inheritBusy;

  function enqueue(work: () => Promise<void>): Promise<void> {
    const run = persistChain.current.then(work).catch(() => undefined);
    persistChain.current = run;
    return run;
  }

  const colors = mode === "dark" ? dark : light;
  const setColors = (next: AdminThemeColorPack) => {
    if (mode === "dark") setDark(next);
    else setLight(next);
  };

  const applyTheme = useCallback((theme: AdminThemePublic) => {
    const next: ThemeSnap = {
      light: theme.light ?? emptyPack(),
      dark: theme.dark ?? emptyPack(),
    };
    themeStateRef.current = next;
    setLight(next.light);
    setDark(next.dark);
  }, []);

  useEffect(() => {
    let cancelled = false;
    setLoadError(null);
    const load = scope === "admin" ? settingsApi.subAppearance() : resellersApi.subAppearance();
    void load
      .then((row) => {
        if (cancelled) return;
        if (scope === "admin") {
          const admin = row as SubscriptionAppearanceAdminRead;
          inheritRef.current = admin.inherit;
          setInherit(admin.inherit);
          setApps(admin.apps);
        } else {
          setResellerAppVisibility((row as SubscriptionAppearanceResellerRead).app_visibility ?? {});
          inheritRef.current = row.inherit;
          setInherit(row.inherit);
        }
        applyTheme(row.theme);
        setBrand(row.brand);
        savedBrandRef.current = brandSnapshot(row.brand);
        setBrandDirty(false);
        setAppsDirty(false);
        setFieldIssues({});
        setReady(true);
      })
      .catch((err) => {
        if (cancelled) return;
        setLoadError(err instanceof ApiError ? err.message : t("settings.subLoadError"));
      });
    return () => {
      cancelled = true;
    };
  }, [applyTheme, reloadToken, scope, t]);

  useEffect(() => {
    if (!active || !ready) return;
    if (section === "theme" && !inheritRef.current) return;
    let cancelled = false;
    const load = scope === "admin" ? settingsApi.subAppearance() : resellersApi.subAppearance();
    void load
      .then((row) => {
        if (cancelled) return;
        inheritRef.current = row.inherit;
        setInherit(row.inherit);
        applyTheme(row.theme);
      })
      .catch(() => undefined);
    return () => {
      cancelled = true;
    };
  }, [active, applyTheme, ready, scope, section]);

  useEffect(() => {
    let object: string | null = null;
    let cancelled = false;
    if (!ready || !brand.has_logo) {
      setLogoUrl(null);
      return;
    }
    const fetchLogo = scope === "admin" ? settingsApi.subLogoBlob() : resellersApi.subLogoBlob();
    void fetchLogo
      .then((blob) => {
        if (cancelled) return;
        object = URL.createObjectURL(blob);
        setLogoUrl(object);
      })
      .catch(() => {
        if (!cancelled) setLogoUrl(null);
      });
    return () => {
      cancelled = true;
      if (object) URL.revokeObjectURL(object);
    };
  }, [brand.has_logo, brand.logo_rev, ready, scope]);


  function persistTheme(patch?: Partial<ThemeSnap>) {
    const cur = themeStateRef.current;
    themeStateRef.current = {
      light: patch?.light ?? cur.light,
      dark: patch?.dark ?? cur.dark,
    };
    void enqueue(async () => {
      if (!canWrite) return;
      if (inheritRef.current) return;
      const snap = themeStateRef.current;
      const payload = themePayload(snap.light, snap.dark);
      try {
        const row =
          scope === "admin"
            ? await settingsApi.updateSubTheme(payload)
            : await resellersApi.updateSubTheme(payload);
        if (inheritRef.current) return;
        inheritRef.current = row.inherit;
        setInherit(row.inherit);
        if (themeSnapKey(themeStateRef.current) !== themeSnapKey(snap)) return;
        const next: ThemeSnap = {
          light: row.theme.light ?? emptyPack(),
          dark: row.theme.dark ?? emptyPack(),
        };
        themeStateRef.current = next;
        setLight(next.light);
        setDark(next.dark);
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t("settings.subSaveFailed"));
      }
    });
  }

  useEffect(() => {
    if (!brandDirty && !appsDirty) return;
    const onLeave = (event: BeforeUnloadEvent) => {
      event.preventDefault();
      event.returnValue = "";
    };
    window.addEventListener("beforeunload", onLeave);
    return () => window.removeEventListener("beforeunload", onLeave);
  }, [appsDirty, brandDirty]);

  async function onInherit(next: boolean) {
    const previous = inheritRef.current;
    setInherit(next);
    inheritInflight.current += 1;
    setInheritBusy(true);
    try {
      await enqueue(async () => {
        try {
          const row = await (scope === "admin"
            ? settingsApi.setSubInherit(next)
            : resellersApi.setSubInherit(next));
          inheritRef.current = row.inherit;
          setInherit(row.inherit);
          applyTheme(row.theme);
          toast.success(t("settings.subSaved"));
        } catch (err) {
          inheritRef.current = previous;
          setInherit(previous);
          toast.error(err instanceof ApiError ? err.message : t("settings.subSaveFailed"));
        }
      });
    } finally {
      inheritInflight.current -= 1;
      if (inheritInflight.current === 0) setInheritBusy(false);
    }
  }

  function persistBrand(opts?: { quiet?: boolean }) {
    if (!canWrite) return;
    const issues = brandFieldIssues(brandRef.current);
    setFieldIssues(issues);
    if (hasBrandIssues(issues)) {
      if (!opts?.quiet) {
        toast.error(
          issues.support
            ? t("settings.subSupportInvalid")
            : issues.channel
              ? t("settings.subChannelInvalid")
              : t("settings.subPlainText"),
        );
      }
      return;
    }
    if (!opts?.quiet) setSaving(true);
    const run = enqueue(async () => {
      const payload = brandRef.current;
      if (brandSnapshot(payload) === savedBrandRef.current) return;
      try {
        const write = brandWrite(payload);
        const row =
          scope === "admin"
            ? await settingsApi.updateSubBrand(payload)
            : await resellersApi.updateSubBrand(write);
        savedBrandRef.current = brandSnapshot(row.brand);
        if (brandSnapshot(brandRef.current) === brandSnapshot(payload)) {
          setBrand((prev) => ({
            ...row.brand,
            has_logo: prev.has_logo,
            logo_rev: prev.has_logo ? prev.logo_rev || row.brand.logo_rev : row.brand.logo_rev,
          }));
          setBrandDirty(false);
        } else {
          setBrandDirty(true);
        }
        if (!opts?.quiet) toast.success(t("settings.subSaved"));
      } catch (err) {
        toast.error(err instanceof ApiError ? err.message : t("settings.subSaveFailed"));
      }
    });
    if (!opts?.quiet) void run.finally(() => setSaving(false));
  }

  async function onSaveResellerAppVisibility() {
    if (!canWrite || scope !== "reseller") return;
    setSaving(true);
    try {
      await enqueue(async () => {
        const payload = resellerAppVisibilityRef.current;
        if (!payload) return;
        try {
          const row = await resellersApi.updateSubAppVisibility(payload);
          if (resellerAppVisibilityRef.current === payload) {
            setResellerAppVisibility(row.app_visibility);
            setAppsDirty(false);
          }
          toast.success(t("settings.subSaved"));
        } catch (err) {
          toast.error(err instanceof ApiError ? err.message : t("settings.subSaveFailed"));
        }
      });
    } finally {
      setSaving(false);
    }
  }

  async function onSaveApps() {
    if (!canWrite) return;
    const payload = appsRef.current;
    if (!payload) return;
    const invalid = PROTOCOLS.some((protocol) =>
      PLATFORMS.some((platform) => !isValidAppUrl(payload[protocol][platform])),
    );
    if (invalid) {
      toast.error(t("settings.subUrlHttps"));
      return;
    }
    setSaving(true);
    try {
      await enqueue(async () => {
        const next = appsRef.current;
        if (!next) return;
        try {
          const row = await settingsApi.updateSubApps(next);
          if (JSON.stringify(appsRef.current) === JSON.stringify(next)) {
            setApps(row.apps);
            setAppsDirty(false);
          }
          toast.success(t("settings.subSaved"));
        } catch (err) {
          toast.error(err instanceof ApiError ? err.message : t("settings.subSaveFailed"));
        }
      });
    } finally {
      setSaving(false);
    }
  }

  async function onPickLogo(file: File | undefined) {
    if (!file || !canWrite) return;
    if (file.type && !file.type.startsWith("image/")) {
      toast.error(t("settings.imageInvalid"));
      return;
    }
    try {
      const blob = await prepareUploadImage(file, true);
      await enqueue(async () => {
        try {
          const row =
            scope === "admin" ? await settingsApi.uploadSubLogo(blob) : await resellersApi.uploadSubLogo(blob);
          setBrand((prev) => ({ ...prev, has_logo: row.brand.has_logo, logo_rev: row.brand.logo_rev }));
          toast.success(t("settings.subLogoApplied"));
        } catch (err) {
          toast.error(err instanceof ApiError ? err.message : t("settings.imageInvalid"));
        }
      });
    } catch (err) {
      const tooLarge = err instanceof Error && err.message === "too-large";
      toast.error(
        err instanceof ApiError
          ? err.message
          : t(tooLarge ? "settings.imageTooLarge" : "settings.imageInvalid"),
      );
    }
  }

  async function onRemoveLogo() {
    if (!canWrite) return;
    try {
      await enqueue(async () => {
        try {
          const row = scope === "admin" ? await settingsApi.deleteSubLogo() : await resellersApi.deleteSubLogo();
          setBrand((prev) => ({ ...prev, has_logo: row.brand.has_logo, logo_rev: row.brand.logo_rev }));
        } catch (err) {
          toast.error(err instanceof ApiError ? err.message : t("settings.subSaveFailed"));
        }
      });
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("settings.subSaveFailed"));
    }
  }

  async function onResetTheme() {
    if (!canWrite) return;
    setResetting(true);
    try {
      await enqueue(async () => {
        try {
          const row = scope === "admin" ? await settingsApi.resetSubTheme() : await resellersApi.resetSubTheme();
          inheritRef.current = row.inherit;
          setInherit(row.inherit);
          applyTheme(row.theme);
          setResetOpen(false);
          toast.success(t("settings.subThemeResetDone"));
        } catch (err) {
          toast.error(err instanceof ApiError ? err.message : t("settings.subSaveFailed"));
        }
      });
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("settings.subSaveFailed"));
    } finally {
      setResetting(false);
    }
  }

  function patchBrand(next: SubscriptionBrandPublic) {
    setBrand(next);
    setBrandDirty(brandSnapshot(next) !== savedBrandRef.current);
    setFieldIssues(brandFieldIssues(next));
  }

  const brandCleared =
    !brand.name.trim() &&
    !brand.welcome_text.trim() &&
    !brand.support_contact.trim() &&
    !brand.channel_url.trim() &&
    !brand.has_logo;

  async function onResetBrandToOwner() {
    if (!canWrite || scope !== "reseller") return;
    const hadLogo = brand.has_logo;
    setBrandResetting(true);
    try {
      await enqueue(async () => {
        try {
          const cleared = {
            name: "",
            welcome_text: "",
            support_contact: "",
            channel_url: "",
          };
          const row = await resellersApi.updateSubBrand(cleared);
          if (row.brand.has_logo || hadLogo) {
            const afterLogo = await resellersApi.deleteSubLogo();
            setBrand(afterLogo.brand);
            savedBrandRef.current = brandSnapshot(afterLogo.brand);
          } else {
            setBrand(row.brand);
            savedBrandRef.current = brandSnapshot(row.brand);
          }
          setBrandDirty(false);
          setFieldIssues({});
          setBrandResetOpen(false);
          toast.success(t("settings.subBrandResetOwnerDone"));
        } catch (err) {
          toast.error(err instanceof ApiError ? err.message : t("settings.subSaveFailed"));
        }
      });
    } finally {
      setBrandResetting(false);
    }
  }

  const showTheme = section === "theme";
  const showBrand = section === "brand";
  const supportHref = telegramHref(brand.support_contact);
  const channelHref = telegramHref(brand.channel_url);

  if (loadError && !ready) {
    return <ErrorState message={loadError} onRetry={() => setReloadToken((n) => n + 1)} />;
  }

  if (!ready) {
    return (
      <div className="min-w-0 space-y-4">
        <Skeleton className="h-6 w-2/3 max-w-md" />
        <Skeleton className="h-28 w-full rounded-lg" />
        <Skeleton className="h-48 w-full rounded-lg" />
      </div>
    );
  }

  return (
    <div className="min-w-0 space-y-4">
      <p className="text-sm text-muted-foreground">
        {showBrand
          ? scope === "reseller"
            ? t("settings.subBrandSectionHintReseller")
            : t("settings.subBrandSectionHint")
          : scope === "reseller"
            ? t("settings.subThemeHintReseller")
            : t("settings.subThemeHint")}
      </p>

      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.subPreviewTitle")}</CardTitle>
          <CardDescription>
            {showBrand
              ? scope === "reseller"
                ? t("settings.subPreviewHintBrandReseller")
                : t("settings.subPreviewHintBrand")
              : scope === "reseller"
                ? t("settings.subPreviewHintThemeReseller")
                : t("settings.subPreviewHintTheme")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div
            className="overflow-hidden rounded-[14px] border p-4"
            style={{
              borderColor: cssHex(colors.accent) ?? "var(--card-bd)",
            }}
          >
            <div
              className="rounded-[12px] px-3 py-3"
              style={{
                color: cssHex(colors.textPrimary),
                background: "var(--apd-neo-surface)",
              }}
            >
              <div className="flex min-w-0 items-center gap-2">
                {logoUrl ? (
                  // eslint-disable-next-line @next/next/no-img-element
                  <img src={logoUrl} alt="" className="h-9 w-9 shrink-0 rounded-md object-contain" />
                ) : null}
                <p dir="auto" className="min-w-0 truncate text-sm font-semibold">
                  {brand.name.trim() ||
                    (scope === "reseller" ? t("settings.subPreviewEmptyName") : t("subscription.headerLabel"))}
                </p>
              </div>
              {brand.welcome_text.trim() ? (
                <p
                  dir="auto"
                  className="mt-2 line-clamp-2 text-xs"
                  style={{ color: cssHex(colors.textMuted) || undefined, opacity: cssHex(colors.textMuted) ? 1 : 0.75 }}
                >
                  {brand.welcome_text}
                </p>
              ) : null}
              {showBrand && (supportHref || channelHref) ? (
                <div className="mt-3 flex min-w-0 flex-wrap gap-2">
                  {supportHref ? (
                    <a
                      href={supportHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="rounded-md border border-border/80 px-2 py-1 text-[11px] font-medium"
                    >
                      {t("subscription.support")}
                    </a>
                  ) : null}
                  {channelHref ? (
                    <a
                      href={channelHref}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="rounded-md border border-border/80 px-2 py-1 text-[11px] font-medium"
                    >
                      {t("subscription.channel")}
                    </a>
                  ) : null}
                </div>
              ) : null}
            </div>
          </div>
        </CardContent>
      </Card>

      {showTheme ? (
      <>
      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.subInherit")}</CardTitle>
          <CardDescription>{t("settings.subInheritHint")}</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex min-w-0 items-center justify-between gap-3">
            <Label htmlFor="sub-inherit" className="min-w-0 flex-1 break-words text-sm">
              {t("settings.subInherit")}
            </Label>
            <Switch id="sub-inherit" checked={inherit} disabled={!ready || inheritBusy || !canWrite} onCheckedChange={(v) => void onInherit(v)} />
          </div>
        </CardContent>
      </Card>



      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.textPrimary")}</CardTitle>
          <CardDescription>{t("settings.subTextPrimaryHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <SwatchRow
            presets={PRIMARY_PRESETS}
            value={colors.textPrimary ?? null}
            customColor="#1a2130"
            pickerId="sub-primary"
            disabled={!ready || themeLocked}
            onSelect={(v) => {
              const next = { ...colors, textPrimary: v };
              setColors(next);
              void persistTheme(mode === "dark" ? { dark: next } : { light: next });
            }}
            onCustom={(v) => {
              const next = { ...colors, textPrimary: v };
              setColors(next);
              void persistTheme(mode === "dark" ? { dark: next } : { light: next });
            }}
          />
          {colors.textPrimary != null ? (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs text-muted-foreground"
              disabled={!ready || themeLocked}
              onClick={() => {
                const next = { ...colors, textPrimary: null };
                setColors(next);
                void persistTheme(mode === "dark" ? { dark: next } : { light: next });
              }}
            >
              {t("settings.textColorReset")}
            </Button>
          ) : null}
        </CardContent>
      </Card>

      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.textMuted")}</CardTitle>
          <CardDescription>{t("settings.subTextMutedHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <SwatchRow
            presets={MUTED_PRESETS}
            value={colors.textMuted ?? null}
            customColor="#5a6779"
            pickerId="sub-muted"
            disabled={!ready || themeLocked}
            onSelect={(v) => {
              const next = { ...colors, textMuted: v };
              setColors(next);
              void persistTheme(mode === "dark" ? { dark: next } : { light: next });
            }}
            onCustom={(v) => {
              const next = { ...colors, textMuted: v };
              setColors(next);
              void persistTheme(mode === "dark" ? { dark: next } : { light: next });
            }}
          />
          {colors.textMuted != null ? (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs text-muted-foreground"
              disabled={!ready || themeLocked}
              onClick={() => {
                const next = { ...colors, textMuted: null };
                setColors(next);
                void persistTheme(mode === "dark" ? { dark: next } : { light: next });
              }}
            >
              {t("settings.textColorReset")}
            </Button>
          ) : null}
        </CardContent>
      </Card>

      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.accentColor")}</CardTitle>
          <CardDescription>{t("settings.subAccentHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <SwatchRow
            presets={ACCENT_PRESETS}
            value={colors.accent ?? null}
            customColor="#2e6ff2"
            pickerId="sub-accent"
            disabled={!ready || themeLocked}
            onSelect={(v) => {
              const next = { ...colors, accent: v };
              setColors(next);
              void persistTheme(mode === "dark" ? { dark: next } : { light: next });
            }}
            onCustom={(v) => {
              const next = { ...colors, accent: v };
              setColors(next);
              void persistTheme(mode === "dark" ? { dark: next } : { light: next });
            }}
          />
          {colors.accent != null ? (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs text-muted-foreground"
              disabled={!ready || themeLocked}
              onClick={() => {
                const next = { ...colors, accent: null };
                setColors(next);
                void persistTheme(mode === "dark" ? { dark: next } : { light: next });
              }}
            >
              {t("settings.accentColorReset")}
            </Button>
          ) : null}
        </CardContent>
      </Card>

      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.accentGradient")}</CardTitle>
          <CardDescription>{t("settings.subAccentGradientHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <SwatchRow
            presets={ACCENT_PRESETS}
            value={colors.accentGradient ?? null}
            customColor="#7c5cf5"
            pickerId="sub-accent-2"
            disabled={!ready || themeLocked}
            onSelect={(v) => {
              const next = { ...colors, accentGradient: v };
              setColors(next);
              void persistTheme(mode === "dark" ? { dark: next } : { light: next });
            }}
            onCustom={(v) => {
              const next = { ...colors, accentGradient: v };
              setColors(next);
              void persistTheme(mode === "dark" ? { dark: next } : { light: next });
            }}
          />
          {colors.accentGradient != null ? (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 px-2 text-xs text-muted-foreground"
              disabled={!ready || themeLocked}
              onClick={() => {
                const next = { ...colors, accentGradient: null };
                setColors(next);
                void persistTheme(mode === "dark" ? { dark: next } : { light: next });
              }}
            >
              {t("settings.accentGradientReset")}
            </Button>
          ) : null}
        </CardContent>
      </Card>


      </>
      ) : null}

      {showBrand ? (
      <>
      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.subBrandTitle")}</CardTitle>
          <CardDescription>{t("settings.subBrandHint")}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <Label htmlFor="sub-brand-name">{t("settings.subBrandName")}</Label>
              <span className="text-xs tabular-nums text-muted-foreground">
                {t("settings.subChars", { used: brand.name.length, max: 64 })}
              </span>
            </div>
            <Input
              id="sub-brand-name"
              dir="auto"
              maxLength={64}
              value={brand.name}
              disabled={!ready || !canWrite}
              onChange={(e) => patchBrand({ ...brand, name: e.target.value })}
              onBlur={() => {
                if (brandSnapshot(brandRef.current) !== savedBrandRef.current) persistBrand({ quiet: true });
              }}
            />
            {fieldIssues.name ? <p className="text-xs text-destructive">{t("settings.subPlainText")}</p> : null}
          </div>
          <div className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <Label htmlFor="sub-welcome">{t("settings.subWelcome")}</Label>
              <span className="text-xs tabular-nums text-muted-foreground">
                {t("settings.subChars", { used: brand.welcome_text.length, max: 280 })}
              </span>
            </div>
            <Textarea
              id="sub-welcome"
              dir="auto"
              maxLength={280}
              value={brand.welcome_text}
              disabled={!ready || !canWrite}
              onChange={(e) => patchBrand({ ...brand, welcome_text: e.target.value })}
              onBlur={() => {
                if (brandSnapshot(brandRef.current) !== savedBrandRef.current) persistBrand({ quiet: true });
              }}
            />
            {fieldIssues.welcome ? <p className="text-xs text-destructive">{t("settings.subPlainText")}</p> : null}
          </div>
          <div className="space-y-2">
            <Label htmlFor="sub-support">{t("settings.subSupport")}</Label>
            <Input
              id="sub-support"
              dir="ltr"
              maxLength={128}
              placeholder={t("settings.subSupportPlaceholder")}
              value={brand.support_contact}
              disabled={!ready || !canWrite}
              onChange={(e) => patchBrand({ ...brand, support_contact: e.target.value })}
              onBlur={() => {
                if (brandSnapshot(brandRef.current) !== savedBrandRef.current) persistBrand({ quiet: true });
              }}
            />
            {fieldIssues.support ? <p className="text-xs text-destructive">{t("settings.subSupportInvalid")}</p> : null}
          </div>
          <div className="space-y-2">
            <Label htmlFor="sub-channel">{t("settings.subChannel")}</Label>
            <Input
              id="sub-channel"
              dir="ltr"
              maxLength={128}
              placeholder={t("settings.subChannelPlaceholder")}
              value={brand.channel_url}
              disabled={!ready || !canWrite}
              onChange={(e) => patchBrand({ ...brand, channel_url: e.target.value })}
              onBlur={() => {
                if (brandSnapshot(brandRef.current) !== savedBrandRef.current) persistBrand({ quiet: true });
              }}
            />
            {fieldIssues.channel ? <p className="text-xs text-destructive">{t("settings.subChannelInvalid")}</p> : null}
          </div>
          <div className="space-y-2">
            <Label>{t("settings.subLogo")}</Label>
            {logoUrl ? (
              // eslint-disable-next-line @next/next/no-img-element
              <img
                src={logoUrl}
                alt={brand.name.trim() || t("settings.subLogo")}
                className="h-14 w-14 rounded-lg object-contain ring-1 ring-border"
              />
            ) : null}
            <input
              ref={logoRef}
              type="file"
              accept="image/*"
              className="hidden"
              onChange={(event) => {
                const file = event.target.files?.[0];
                event.target.value = "";
                void onPickLogo(file);
              }}
            />
            <div className="flex flex-wrap gap-2">
              <Button type="button" variant="secondary" disabled={!ready || !canWrite} onClick={() => logoRef.current?.click()}>
                {t("settings.subLogoChoose")}
              </Button>
              <Button type="button" variant="outline" disabled={!ready || !canWrite || !brand.has_logo} onClick={() => void onRemoveLogo()}>
                {t("settings.subLogoRemove")}
              </Button>
            </div>
          </div>
          <Button type="button" disabled={!ready || !canWrite || saving} onClick={() => persistBrand()}>
            {brandDirty ? t("settings.subUnsaved") : t("settings.subSaveBrand")}
          </Button>
        </CardContent>
      </Card>

      {scope === "reseller" ? (
        <Card className="enterprise-card">
          <CardHeader className="pb-3">
            <CardTitle className="text-base">{t("settings.subBrandResetOwner")}</CardTitle>
            <CardDescription>{t("settings.subBrandResetOwnerHint")}</CardDescription>
          </CardHeader>
          <CardContent>
            <Button
              type="button"
              variant="outline"
              className="w-full sm:w-auto"
              disabled={!ready || !canWrite || brandCleared || brandResetting}
              onClick={() => setBrandResetOpen(true)}
            >
              {t("settings.subBrandResetOwner")}
            </Button>
          </CardContent>
        </Card>
      ) : null}

      {scope === "reseller" && resellerAppVisibility ? (
        <ResellerSubAppVisibility
          value={resellerAppVisibility}
          protocols={PROTOCOLS}
          platforms={PLATFORMS}
          disabled={!ready || !canWrite || saving}
          dirty={appsDirty}
          onChange={(next) => {
            resellerAppVisibilityRef.current = next;
            setResellerAppVisibility(next);
            setAppsDirty(true);
          }}
          onSave={() => void onSaveResellerAppVisibility()}
        />
      ) : null}

      {scope === "admin" && apps ? (
        <Card className="enterprise-card">
          <CardHeader className="pb-3">
            <CardTitle className="text-base">{t("settings.subAppsTitle")}</CardTitle>
            <CardDescription>{t("settings.subAppsHint")}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            {PROTOCOLS.map((protocol) => (
              <div key={protocol} className="space-y-2 rounded-lg border border-border/70 p-3">
                <p className="text-sm font-medium">{t(`settings.subAppProtocol.${protocol}`)}</p>
                <div className="grid gap-3 sm:grid-cols-2">
                  {PLATFORMS.map((platform) => {
                    const row = apps[protocol];
                    const hidden = row.hidden?.[platform] === true;
                    const inputId = `subscription-app-${protocol}-${platform}`;
                    function update(link: string, hide: boolean) {
                      const visibility = { ...row.hidden };
                      if (hide) visibility[platform] = true;
                      else delete visibility[platform];
                      setApps({ ...apps!, [protocol]: { ...row, [platform]: link, hidden: visibility } });
                      setAppsDirty(true);
                    }
                    return (
                      <div key={platform} className="min-w-0 space-y-1">
                        <Label htmlFor={inputId} className="text-xs text-muted-foreground">{t(`settings.subAppPlatform.${platform}`)}</Label>
                        <Input
                          id={inputId}
                          dir="ltr"
                          maxLength={512}
                          placeholder={displayAppHref("", protocol, platform) ?? undefined}
                          value={row[platform]}
                          disabled={!ready || !canWrite || hidden}
                          onChange={(e) => update(e.target.value, false)}
                        />
                        {row[platform].trim() && !isValidAppUrl(row[platform]) ? (
                          <p className="text-[11px] text-destructive">{t("settings.subUrlHttps")}</p>
                        ) : null}
                        <div className="flex flex-wrap gap-1">
                          <Button type="button" size="sm" variant="ghost" aria-pressed={hidden} disabled={!ready || !canWrite} onClick={() => update(row[platform], !hidden)}>
                            {t(hidden ? "settings.subAppShow" : "settings.subAppHide")}
                          </Button>
                          <Button type="button" size="sm" variant="ghost" disabled={!ready || !canWrite || (!row[platform] && !hidden)} onClick={() => update("", false)}>
                            {t("settings.subAppRestore")}
                          </Button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            ))}
            <Button type="button" disabled={!ready || !canWrite || saving} onClick={() => void onSaveApps()}>
              {appsDirty ? t("settings.subUnsaved") : t("settings.subSaveApps")}
            </Button>
          </CardContent>
        </Card>
      ) : null}
      </>
      ) : null}

      {showTheme ? (
      <Card className="enterprise-card">
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{t("settings.subThemeResetAll")}</CardTitle>
          <CardDescription>
            {scope === "reseller" ? t("settings.subThemeResetAllHintReseller") : t("settings.subThemeResetAllHint")}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Button
            type="button"
            variant="outline"
            className="w-full sm:w-auto"
            disabled={!ready || !canWrite || resetting}
            onClick={() => setResetOpen(true)}
          >
            {t("settings.subThemeResetAll")}
          </Button>
        </CardContent>
      </Card>
      ) : null}

      {showTheme ? (
      <AlertDialog open={resetOpen} onOpenChange={setResetOpen}>
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("settings.subThemeResetAll")}</AlertDialogTitle>
            <AlertDialogDescription>
              {scope === "reseller" ? t("settings.subThemeResetConfirmReseller") : t("settings.subThemeResetConfirm")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={resetting}>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={resetting}
              onClick={(event) => {
                event.preventDefault();
                void onResetTheme();
              }}
            >
              {t("settings.subThemeResetAll")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      ) : null}

      {showBrand && scope === "reseller" ? (
      <AlertDialog open={brandResetOpen} onOpenChange={setBrandResetOpen}>
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("settings.subBrandResetOwner")}</AlertDialogTitle>
            <AlertDialogDescription>{t("settings.subBrandResetOwnerConfirm")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={brandResetting}>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={brandResetting}
              onClick={(event) => {
                event.preventDefault();
                void onResetBrandToOwner();
              }}
            >
              {t("settings.subBrandResetOwner")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      ) : null}
    </div>
  );
}
