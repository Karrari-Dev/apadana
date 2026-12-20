"use client";

import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Plus, Pencil, Trash2, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { speedTierPresetsApi } from "@/lib/api/endpoints";
import { useI18n } from "@/components/providers/i18n-provider";
import shellStyles from "@/components/layout/panel-shell.module.css";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownSelect,
  DropdownSelectGroup,
  type DropdownSelectOption,
} from "@/components/ui/dropdown-select";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { TierLineEditor, TierLinePreview } from "@/components/speed-tiers/tier-line-editor";
import lineStyles from "@/components/speed-tiers/tier-line-editor.module.css";
import type { SpeedTier, SpeedTierPreset, TieredSpeedMode, TieredSpeedWindow } from "@/types/api";

const WINDOWS: TieredSpeedWindow[] = ["12h", "24h", "7d", "30d", "total"];

function defaultTiersForMode(mode: TieredSpeedMode): SpeedTier[] {
  return mode === "percent"
    ? [
        { threshold: 50, speed_mbps: 20 },
        { threshold: 80, speed_mbps: 5 },
      ]
    : [
        { threshold: 20, speed_mbps: 20 },
        { threshold: 50, speed_mbps: 5 },
      ];
}

export function SettingsTieredSpeedPanel() {
  const { t } = useI18n();
  const queryClient = useQueryClient();

  const presetsQuery = useQuery({
    queryKey: ["speed-tier-presets"],
    queryFn: () => speedTierPresetsApi.list(),
  });

  const [dialogOpen, setDialogOpen] = useState(false);
  const [editing, setEditing] = useState<SpeedTierPreset | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<SpeedTierPreset | null>(null);

  const [name, setName] = useState("");
  const [mode, setMode] = useState<TieredSpeedMode>("gb");
  const [resetWindow, setResetWindow] = useState<TieredSpeedWindow>("24h");
  const [tiers, setTiers] = useState<SpeedTier[]>(defaultTiersForMode("gb"));
  const [formError, setFormError] = useState<string | null>(null);

  function openCreate() {
    setEditing(null);
    setName("");
    setMode("gb");
    setResetWindow("24h");
    setTiers(defaultTiersForMode("gb"));
    setFormError(null);
    setDialogOpen(true);
  }

  function openEdit(preset: SpeedTierPreset) {
    setEditing(preset);
    setName(preset.name);
    setMode(preset.mode);
    setResetWindow(preset.window);
    setTiers(preset.tiers.map((item) => ({ ...item })));
    setFormError(null);
    setDialogOpen(true);
  }

  function windowLabel(w: TieredSpeedWindow): string {
    switch (w) {
      case "12h":
        return t("tieredSpeed.window12h");
      case "24h":
        return t("tieredSpeed.window24h");
      case "7d":
        return t("tieredSpeed.window7d");
      case "30d":
        return t("tieredSpeed.window30d");
      default:
        return t("tieredSpeed.windowTotal");
    }
  }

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

  const saveMutation = useMutation({
    mutationFn: async () => {
      const trimmed = name.trim();
      if (!trimmed) {
        throw new Error(t("tieredSpeed.validationNameRequired"));
      }
      const sorted = [...tiers].sort((a, b) => a.threshold - b.threshold);
      for (let i = 0; i < sorted.length; i++) {
        const tier = sorted[i];
        if (!Number.isFinite(tier.threshold) || tier.threshold <= 0) {
          throw new Error(t("tieredSpeed.validationThreshold"));
        }
        if (mode === "percent" && tier.threshold > 100) {
          throw new Error(t("tieredSpeed.validationPercentMax"));
        }
        if (i > 0 && tier.threshold <= sorted[i - 1].threshold) {
          throw new Error(t("tieredSpeed.validationOrder"));
        }
        if (!Number.isFinite(tier.speed_mbps) || tier.speed_mbps < 1) {
          throw new Error(t("tieredSpeed.validationSpeed"));
        }
        if (i > 0 && tier.speed_mbps >= sorted[i - 1].speed_mbps) {
          throw new Error(t("tieredSpeed.decreasingError"));
        }
      }
      const payload = {
        name: trimmed,
        mode,
        window: resetWindow,
        tiers: sorted,
      };
      if (editing) {
        return speedTierPresetsApi.update(editing.id, payload);
      }
      return speedTierPresetsApi.create(payload);
    },
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["speed-tier-presets"] });
      setDialogOpen(false);
      toast.success(editing ? t("tieredSpeed.presetUpdated") : t("tieredSpeed.presetCreated"));
    },
    onError: (err) => {
      const msg = err instanceof ApiError ? err.message : err instanceof Error ? err.message : t("common.error");
      setFormError(msg);
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: number) => speedTierPresetsApi.remove(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ["speed-tier-presets"] });
      setDeleteTarget(null);
      toast.success(t("tieredSpeed.presetDeleted"));
    },
    onError: (err) => {
      toast.error(err instanceof ApiError ? err.message : t("common.error"));
    },
  });

  const items = presetsQuery.data?.items ?? [];

  return (
    <Card className="enterprise-card">
      <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="space-y-1">
          <CardTitle>{t("tieredSpeed.presetsTitle")}</CardTitle>
          <CardDescription>{t("tieredSpeed.presetsDescription")}</CardDescription>
        </div>
        <Button type="button" onClick={openCreate} className="shrink-0">
          <Plus className="h-4 w-4" />
          {t("tieredSpeed.newPreset")}
        </Button>
      </CardHeader>
      <CardContent className="space-y-4">
        {presetsQuery.isLoading ? (
          <div className="space-y-3">
            <Skeleton className="h-28 w-full rounded-[18px]" />
            <Skeleton className="h-28 w-full rounded-[18px]" />
          </div>
        ) : items.length === 0 ? (
          <div className={lineStyles.presetEmpty}>
            {t("tieredSpeed.noPresets")}
          </div>
        ) : (
          <div className="space-y-4">
            {items.map((preset) => (
              <div key={preset.id} className={lineStyles.presetCard}>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-sm">{preset.name}</span>
                    <Badge variant="outline">
                      {preset.mode === "percent" ? t("tieredSpeed.modePercent") : t("tieredSpeed.modeGB")}
                    </Badge>
                    <Badge variant="secondary">{windowLabel(preset.window)}</Badge>
                    <Badge variant="secondary">
                      {t("tieredSpeed.linkedUsersCount", { count: preset.linked_users_count })}
                    </Badge>
                  </div>
                  <div className="flex items-center gap-2">
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => openEdit(preset)}
                    >
                      <Pencil className="h-3.5 w-3.5" />
                      {t("common.edit")}
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => setDeleteTarget(preset)}
                    >
                      <Trash2 className="h-3.5 w-3.5 text-destructive" />
                    </Button>
                  </div>
                </div>
                <TierLinePreview mode={preset.mode} tiers={preset.tiers} />
              </div>
            ))}
          </div>
        )}
      </CardContent>

      <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
        <DialogContent
          initialFocus="content"
          className={`apd-neo-tokens max-w-2xl ${shellStyles.dialog}`}
        >
          <DialogHeader>
            <DialogTitle>
              {editing ? t("tieredSpeed.editPreset") : t("tieredSpeed.newPreset")}
            </DialogTitle>
            <DialogDescription>{t("tieredSpeed.presetDialogDescription")}</DialogDescription>
          </DialogHeader>

          {formError ? (
            <div className="rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {formError}
            </div>
          ) : null}

          <DropdownSelectGroup>
            <div className="space-y-4">
              <div className="space-y-1.5">
                <Label htmlFor="preset-name">{t("tieredSpeed.presetName")}</Label>
                <Input
                  id="preset-name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder={t("tieredSpeed.presetNamePlaceholder")}
                />
              </div>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                <div className="space-y-1.5">
                  <Label>{t("tieredSpeed.conditionType")}</Label>
                  <div className={lineStyles.modeGroup}>
                    <button
                      type="button"
                      className={`${lineStyles.modeBtn} ${mode === "gb" ? lineStyles.modeBtnActive : ""}`}
                      onClick={() => {
                        if (mode !== "gb") {
                          setMode("gb");
                          setTiers(defaultTiersForMode("gb"));
                        }
                      }}
                    >
                      {t("tieredSpeed.modeGB")}
                    </button>
                    <button
                      type="button"
                      className={`${lineStyles.modeBtn} ${mode === "percent" ? lineStyles.modeBtnActive : ""}`}
                      onClick={() => {
                        if (mode !== "percent") {
                          setMode("percent");
                          setTiers(defaultTiersForMode("percent"));
                        }
                      }}
                    >
                      {t("tieredSpeed.modePercent")}
                    </button>
                  </div>
                </div>

                <div className="space-y-1.5">
                  <Label>{t("tieredSpeed.resetWindow")}</Label>
                  <DropdownSelect
                    aria-label={t("tieredSpeed.resetWindow")}
                    value={resetWindow}
                    onValueChange={setResetWindow}
                    options={windowOptions}
                  />
                </div>
              </div>

              <div className="space-y-2">
                <Label>{t("tieredSpeed.tiersLabel")}</Label>
                <TierLineEditor mode={mode} tiers={tiers} onChange={setTiers} />
              </div>
            </div>
          </DropdownSelectGroup>

          <div className="flex flex-wrap justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setDialogOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              disabled={saveMutation.isPending}
              onClick={() => saveMutation.mutate()}
            >
              {saveMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
              {t("common.save")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>

      <Dialog open={deleteTarget != null} onOpenChange={(open) => !open && setDeleteTarget(null)}>
        <DialogContent className={`apd-neo-tokens max-w-md ${shellStyles.dialog}`}>
          <DialogHeader>
            <DialogTitle>{t("tieredSpeed.deletePresetTitle")}</DialogTitle>
            <DialogDescription>
              {t("tieredSpeed.deletePresetDescription", {
                name: deleteTarget?.name ?? "",
                count: deleteTarget?.linked_users_count ?? 0,
              })}
            </DialogDescription>
          </DialogHeader>
          <div className="flex flex-wrap justify-end gap-2 pt-2">
            <Button type="button" variant="outline" onClick={() => setDeleteTarget(null)}>
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={deleteMutation.isPending}
              onClick={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
            >
              {deleteMutation.isPending ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
              {t("common.delete")}
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
