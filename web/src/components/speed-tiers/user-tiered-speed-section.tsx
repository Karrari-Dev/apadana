"use client";

import { useEffect, useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { Lock } from "lucide-react";
import { speedTierPresetsApi } from "@/lib/api/endpoints";
import { useI18n } from "@/components/providers/i18n-provider";
import { DropdownSelect, type DropdownSelectOption } from "@/components/ui/dropdown-select";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { TierLineEditor } from "@/components/speed-tiers/tier-line-editor";
import lineStyles from "@/components/speed-tiers/tier-line-editor.module.css";
import type { SpeedTier, TieredSpeedConfig, TieredSpeedMode, TieredSpeedWindow } from "@/types/api";

const WINDOWS: TieredSpeedWindow[] = ["12h", "24h", "7d", "30d", "total"];
const CUSTOM_VALUE = "__custom__";

function defaultTiers(mode: TieredSpeedMode, maxSpeedMbps?: number | null): SpeedTier[] {
  const firstSpeed = maxSpeedMbps != null && maxSpeedMbps > 0 ? Math.min(20, Math.max(2, Math.floor(maxSpeedMbps))) : 20;
  const secondSpeed = Math.max(1, Math.min(5, firstSpeed - 1));
  return mode === "percent"
    ? [
        { threshold: 50, speed_mbps: firstSpeed },
        { threshold: 80, speed_mbps: secondSpeed },
      ]
    : [
        { threshold: 20, speed_mbps: firstSpeed },
        { threshold: 50, speed_mbps: secondSpeed },
      ];
}

export function defaultTieredSpeedConfig(existing?: TieredSpeedConfig | null, maxSpeedMbps?: number | null): TieredSpeedConfig {
  if (existing && existing.enabled) {
    return {
      enabled: true,
      preset_id: existing.preset_id ?? null,
      mode: existing.mode === "percent" ? "percent" : "gb",
      window: existing.window ?? "24h",
      tiers: existing.tiers?.length
        ? existing.tiers.map((item) => ({ ...item }))
        : defaultTiers(existing.mode === "percent" ? "percent" : "gb", maxSpeedMbps),
    };
  }
  return {
    enabled: false,
    preset_id: null,
    mode: "gb",
    window: "24h",
    tiers: defaultTiers("gb", maxSpeedMbps),
  };
}

export type TieredSpeedValidationError =
  | "empty_tiers"
  | "non_increasing_threshold"
  | "non_decreasing_speed"
  | "exceeds_max_speed"
  | null;

export function validateTieredSpeedConfig(
  cfg: TieredSpeedConfig,
  maxSpeedMbps?: number | null,
): TieredSpeedValidationError {
  if (!cfg.enabled) return null;
  if (!cfg.tiers.length) return "empty_tiers";
  const sorted = [...cfg.tiers].sort((a, b) => a.threshold - b.threshold);
  for (let i = 0; i < sorted.length; i++) {
    const tier = sorted[i];
    if (!Number.isFinite(tier.threshold) || tier.threshold <= 0) return "non_increasing_threshold";
    if (i > 0 && tier.threshold <= sorted[i - 1].threshold) return "non_increasing_threshold";
    if (!Number.isFinite(tier.speed_mbps) || tier.speed_mbps < 1) return "non_decreasing_speed";
    if (i > 0 && tier.speed_mbps >= sorted[i - 1].speed_mbps) return "non_decreasing_speed";
    if (maxSpeedMbps != null && maxSpeedMbps > 0 && tier.speed_mbps > maxSpeedMbps) {
      return "exceeds_max_speed";
    }
  }
  return null;
}

interface UserTieredSpeedSectionProps {
  value: TieredSpeedConfig;
  hasFiniteVolume: boolean;
  disabled?: boolean;
  open: boolean;
  allowPresets?: boolean;
  maxSpeedMbps?: number | null;
  title?: string;
  subtitle?: string;
  switchId?: string;
  onChange: (next: TieredSpeedConfig) => void;
}

export function UserTieredSpeedSection({
  value,
  hasFiniteVolume,
  disabled = false,
  open,
  allowPresets = true,
  maxSpeedMbps = null,
  title,
  subtitle,
  switchId = "tiered_speed_enabled",
  onChange,
}: UserTieredSpeedSectionProps) {
  const { t } = useI18n();

  const presetsQuery = useQuery({
    queryKey: ["speed-tier-presets"],
    queryFn: () => speedTierPresetsApi.list(),
    enabled: allowPresets && open && value.enabled,
    staleTime: 30_000,
  });

  const presets = useMemo(() => presetsQuery.data?.items ?? [], [presetsQuery.data?.items]);

  useEffect(() => {
    if (!hasFiniteVolume && value.enabled && value.mode === "percent") {
      onChange({
        ...value,
        preset_id: null,
        mode: "gb",
        tiers: defaultTiers("gb", maxSpeedMbps),
      });
    }
  }, [hasFiniteVolume, value, maxSpeedMbps, onChange]);

  const presetOptions = useMemo<DropdownSelectOption<string>[]>(() => {
    const items: DropdownSelectOption<string>[] = [
      { value: CUSTOM_VALUE, label: t("tieredSpeed.customOption") },
    ];
    for (const preset of presets) {
      const blocked = preset.mode === "percent" && !hasFiniteVolume;
      items.push({
        value: String(preset.id),
        disabled: blocked,
        label: blocked ? (
          <span className="inline-flex items-center gap-1.5">
            <span>{preset.name}</span>
            <span className="text-xs text-muted-foreground">
              ({t("tieredSpeed.requiresFiniteVolume")})
            </span>
          </span>
        ) : (
          preset.name
        ),
      });
    }
    return items;
  }, [presets, hasFiniteVolume, t]);

  const windowOptions = useMemo<DropdownSelectOption<TieredSpeedWindow>[]>(
    () =>
      WINDOWS.map((w) => ({
        value: w,
        label:
          w === "12h"
            ? t("tieredSpeed.window12h")
            : w === "24h"
              ? t("tieredSpeed.window24h")
              : w === "7d"
                ? t("tieredSpeed.window7d")
                : w === "30d"
                  ? t("tieredSpeed.window30d")
                  : t("tieredSpeed.windowTotal"),
      })),
    [t],
  );

  const validationError = useMemo(
    () => validateTieredSpeedConfig(value, maxSpeedMbps),
    [value, maxSpeedMbps],
  );

  function handlePresetSelect(raw: string) {
    if (raw === CUSTOM_VALUE) {
      onChange({ ...value, preset_id: null });
      return;
    }
    const id = Number(raw);
    const preset = presets.find((p) => p.id === id);
    if (!preset) return;
    if (preset.mode === "percent" && !hasFiniteVolume) return;
    onChange({
      enabled: true,
      preset_id: preset.id,
      mode: preset.mode,
      window: preset.window,
      tiers: preset.tiers.map((item) => ({ ...item })),
    });
  }

  return (
    <div className="sm:col-span-2 border-t border-border pt-4 mt-1 space-y-4">
      <div className="flex items-start justify-between gap-3">
        <div className="space-y-0.5">
          <Label htmlFor={switchId} className="text-sm font-semibold">
            {title ?? t("tieredSpeed.title")}
          </Label>
          <p className="text-xs text-muted-foreground">{subtitle ?? t("tieredSpeed.subtitle")}</p>
        </div>
        <Switch
          id={switchId}
          disabled={disabled}
          checked={value.enabled}
          onCheckedChange={(checked) => {
            if (checked) {
              const mode: TieredSpeedMode = !hasFiniteVolume && value.mode === "percent" ? "gb" : value.mode;
              onChange({
                ...value,
                enabled: true,
                preset_id: allowPresets ? value.preset_id : null,
                mode,
                tiers: value.tiers.length ? value.tiers : defaultTiers(mode, maxSpeedMbps),
              });
            } else {
              onChange({ ...value, enabled: false });
            }
          }}
        />
      </div>

      {value.enabled ? (
        <div className="space-y-4">
          <div className={allowPresets ? "grid grid-cols-1 gap-3 sm:grid-cols-3" : "grid grid-cols-1 gap-3 sm:grid-cols-2"}>
            {allowPresets ? (
              <div className="space-y-1.5">
                <Label>{t("tieredSpeed.selectPreset")}</Label>
                <DropdownSelect
                  disabled={disabled}
                  aria-label={t("tieredSpeed.selectPreset")}
                  value={value.preset_id != null ? String(value.preset_id) : CUSTOM_VALUE}
                  onValueChange={handlePresetSelect}
                  options={presetOptions}
                />
              </div>
            ) : null}

            <div className="space-y-1.5">
              <Label>{t("tieredSpeed.resetWindow")}</Label>
              <DropdownSelect
                disabled={disabled}
                aria-label={t("tieredSpeed.resetWindow")}
                value={value.window}
                onValueChange={(w) =>
                  onChange({
                    ...value,
                    preset_id: null,
                    window: w,
                  })
                }
                options={windowOptions}
              />
            </div>

            <div className="space-y-1.5">
              <Label>{t("tieredSpeed.conditionType")}</Label>
              <div className={lineStyles.modeGroup}>
                <button
                  type="button"
                  disabled={disabled}
                  className={`${lineStyles.modeBtn} ${value.mode === "gb" ? lineStyles.modeBtnActive : ""}`}
                  onClick={() => {
                    if (value.mode !== "gb") {
                      onChange({
                        ...value,
                        preset_id: null,
                        mode: "gb",
                        tiers: defaultTiers("gb", maxSpeedMbps),
                      });
                    }
                  }}
                >
                  {t("tieredSpeed.modeGB")}
                </button>
                <button
                  type="button"
                  disabled={disabled || !hasFiniteVolume}
                  className={`${lineStyles.modeBtn} ${value.mode === "percent" ? lineStyles.modeBtnActive : ""}`}
                  onClick={() => {
                    if (hasFiniteVolume && value.mode !== "percent") {
                      onChange({
                        ...value,
                        preset_id: null,
                        mode: "percent",
                        tiers: defaultTiers("percent", maxSpeedMbps),
                      });
                    }
                  }}
                >
                  {!hasFiniteVolume ? <Lock className="h-3 w-3" /> : null}
                  {t("tieredSpeed.modePercent")}
                </button>
              </div>
              {!hasFiniteVolume ? (
                <p className="text-xs text-destructive">{t("tieredSpeed.percentDisabledHint")}</p>
              ) : null}
            </div>
          </div>

          <TierLineEditor
            mode={value.mode}
            tiers={value.tiers}
            disabled={disabled}
            onChange={(tiers) =>
              onChange({
                ...value,
                preset_id: null,
                tiers,
              })
            }
          />

          {validationError === "non_decreasing_speed" ? (
            <p className="text-xs text-destructive">{t("tieredSpeed.decreasingError")}</p>
          ) : validationError === "exceeds_max_speed" && maxSpeedMbps != null ? (
            <p className="text-xs text-destructive">
              {t("tieredSpeed.exceedsMaxSpeedError", { max: maxSpeedMbps })}
            </p>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
