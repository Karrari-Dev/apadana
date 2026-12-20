"use client";

import { useState, type CSSProperties } from "react";
import { Plus, X } from "lucide-react";
import { useI18n } from "@/components/providers/i18n-provider";
import type { SpeedTier, TieredSpeedMode } from "@/types/api";
import styles from "./tier-line-editor.module.css";

const MAX_TIERS = 10;

function formatThreshold(value: number, mode: TieredSpeedMode): string {
  const clean = Number.isInteger(value) ? String(value) : String(Number(value.toFixed(3)));
  return mode === "percent" ? `${clean}%` : `${clean} GB`;
}

function tierTone(index: number, total: number): "warn" | "danger" {
  return index === total - 1 ? "danger" : "warn";
}

function dotPosition(index: number, total: number, isRtl: boolean): number {
  const ltr = ((index + 1) / total) * 100;
  return isRtl ? 100 - ltr : ltr;
}

interface TierLinePreviewProps {
  mode: TieredSpeedMode;
  tiers: SpeedTier[];
}

export function TierLinePreview({ mode, tiers }: TierLinePreviewProps) {
  const { t, locale } = useI18n();
  const isRtl = locale === "fa";
  const sorted = [...tiers].sort((a, b) => a.threshold - b.threshold);
  const count = sorted.length;
  const startPos = isRtl ? 100 : 0;

  const segments: { width: number; tone: "normal" | "warn" | "danger" }[] = [];
  if (count === 0) {
    segments.push({ width: 100, tone: "normal" });
  } else {
    const positions = sorted.map((_, i) => dotPosition(i, count, false));
    let prev = 0;
    positions.forEach((pos, idx) => {
      segments.push({
        width: pos - prev,
        tone: idx === 0 ? "normal" : idx === count - 1 ? "danger" : "warn",
      });
      prev = pos;
    });
  }
  const orderedSegments = isRtl ? [...segments].reverse() : segments;
  const wrapStyle = { "--tier-nodes": count + 1 } as CSSProperties;

  return (
    <div className={styles.trackRow}>
      <div className={styles.trackScroll}>
        <div className={styles.trackWrap} dir="ltr" style={wrapStyle}>
          {orderedSegments.map((seg, i) => (
            <div
              key={i}
              className={`${styles.segment} ${
                seg.tone === "normal"
                  ? styles.segNormal
                  : seg.tone === "warn"
                    ? styles.segWarn
                    : styles.segDanger
              }`}
              style={{ width: `${seg.width}%` }}
            />
          ))}
          <span
            className={`${styles.dot} ${styles.dotNormal} ${styles.dotStatic}`}
            style={{ left: `${startPos}%` }}
          >
            <span className={styles.labelTop}>{mode === "percent" ? "0%" : "0"}</span>
            <span className={`${styles.labelBottom} ${styles.textNormal}`}>
              {t("tieredSpeed.normalSpeed")}
            </span>
          </span>
          {sorted.map((tier, idx) => {
            const tone = tierTone(idx, count);
            const pos = dotPosition(idx, count, isRtl);
            return (
              <span
                key={idx}
                className={`${styles.dot} ${styles.dotStatic} ${
                  tone === "danger" ? styles.dotDanger : styles.dotWarn
                }`}
                style={{ left: `${pos}%` }}
              >
                <span className={styles.labelTop}>{formatThreshold(tier.threshold, mode)}</span>
                <span
                  className={`${styles.labelBottom} ${
                    tone === "danger" ? styles.textDanger : styles.textWarn
                  }`}
                >
                  {`${tier.speed_mbps} Mbps`}
                </span>
              </span>
            );
          })}
        </div>
      </div>
    </div>
  );
}

interface TierLineEditorProps {
  mode: TieredSpeedMode;
  tiers: SpeedTier[];
  disabled?: boolean;
  onChange: (tiers: SpeedTier[]) => void;
}

export function TierLineEditor({ mode, tiers, disabled = false, onChange }: TierLineEditorProps) {
  const { t, locale } = useI18n();
  const isRtl = locale === "fa";
  const [selectedIndex, setSelectedIndex] = useState<number>(0);

  const count = tiers.length;
  const startPos = isRtl ? 100 : 0;

  const segments: { width: number; tone: "normal" | "warn" | "danger" }[] = [];
  if (count === 0) {
    segments.push({ width: 100, tone: "normal" });
  } else {
    const positions = tiers.map((_, i) => dotPosition(i, count, false));
    let prev = 0;
    positions.forEach((pos, idx) => {
      segments.push({
        width: pos - prev,
        tone: idx === 0 ? "normal" : idx === count - 1 ? "danger" : "warn",
      });
      prev = pos;
    });
  }
  const orderedSegments = isRtl ? [...segments].reverse() : segments;
  const wrapStyle = { "--tier-nodes": count + 1 } as CSSProperties;

  function addTier() {
    if (disabled || tiers.length >= MAX_TIERS) return;
    const last = tiers[tiers.length - 1];
    let nextThreshold: number;
    let nextSpeed: number;
    if (!last) {
      nextThreshold = mode === "percent" ? 50 : 20;
      nextSpeed = 20;
    } else if (mode === "percent") {
      nextThreshold = Math.min(100, Math.round(last.threshold + Math.max(5, (100 - last.threshold) / 2)));
      if (nextThreshold <= last.threshold) nextThreshold = Math.min(100, last.threshold + 1);
      nextSpeed = Math.max(1, Math.round(last.speed_mbps / 2));
    } else {
      nextThreshold = Number((last.threshold + Math.max(1, Math.round(last.threshold))).toFixed(2));
      nextSpeed = Math.max(1, Math.round(last.speed_mbps / 2));
    }
    const next = [...tiers, { threshold: nextThreshold, speed_mbps: nextSpeed }];
    onChange(next);
    setSelectedIndex(next.length - 1);
  }

  function updateTier(index: number, patch: Partial<SpeedTier>) {
    const next = tiers.map((item, idx) => (idx === index ? { ...item, ...patch } : item));
    onChange(next);
  }

  function removeTier(index: number) {
    if (disabled || tiers.length <= 1) return;
    const next = tiers.filter((_, idx) => idx !== index);
    onChange(next);
    setSelectedIndex((prev) => Math.max(0, Math.min(prev, next.length - 1)));
  }

  return (
    <div className={styles.root}>
      <div className={styles.trackRow}>
        <div className={styles.trackScroll}>
          <div className={styles.trackWrap} dir="ltr" style={wrapStyle}>
            {orderedSegments.map((seg, i) => (
              <div
                key={i}
                className={`${styles.segment} ${
                  seg.tone === "normal"
                    ? styles.segNormal
                    : seg.tone === "warn"
                      ? styles.segWarn
                      : styles.segDanger
                }`}
                style={{ width: `${seg.width}%` }}
              />
            ))}
            <span
              className={`${styles.dot} ${styles.dotNormal} ${styles.dotStatic}`}
              style={{ left: `${startPos}%` }}
            >
              <span className={styles.labelTop}>{mode === "percent" ? "0%" : "0"}</span>
              <span className={`${styles.labelBottom} ${styles.textNormal}`}>
                {t("tieredSpeed.normalSpeed")}
              </span>
            </span>
            {tiers.map((tier, idx) => {
              const tone = tierTone(idx, count);
              const pos = dotPosition(idx, count, isRtl);
              const isSelected = idx === selectedIndex;
              return (
                <button
                  key={idx}
                  type="button"
                  disabled={disabled}
                  aria-label={t("tieredSpeed.tierNumber", { index: idx + 1 })}
                  className={`${styles.dot} ${
                    tone === "danger" ? styles.dotDanger : styles.dotWarn
                  } ${isSelected ? styles.dotSelected : ""}`}
                  style={{ left: `${pos}%` }}
                  onClick={() => setSelectedIndex(idx)}
                >
                  <span className={styles.labelTop}>{formatThreshold(tier.threshold, mode)}</span>
                  <span
                    className={`${styles.labelBottom} ${
                      tone === "danger" ? styles.textDanger : styles.textWarn
                    }`}
                  >
                    {`${tier.speed_mbps} Mbps`}
                  </span>
                </button>
              );
            })}
          </div>
        </div>
        <button
          type="button"
          className={styles.addBtn}
          disabled={disabled || tiers.length >= MAX_TIERS}
          onClick={addTier}
          title={t("tieredSpeed.addTier")}
          aria-label={t("tieredSpeed.addTier")}
        >
          <Plus className="h-4 w-4" />
        </button>
      </div>

      <div className={styles.rowsWrap}>
        {tiers.map((tier, idx) => {
          const tone = tierTone(idx, count);
          return (
            <div
              key={idx}
              className={`${styles.tierRow} ${idx === selectedIndex ? styles.tierRowSelected : ""}`}
              onClick={() => setSelectedIndex(idx)}
            >
              <span
                className={`${styles.bullet} ${
                  tone === "danger" ? styles.bulletDanger : styles.bulletWarn
                }`}
              />
              <span className={styles.tierLabel}>{t("tieredSpeed.tierFrom", { index: idx + 1 })}</span>
              <input
                type="number"
                step="any"
                min={mode === "percent" ? 1 : 0.001}
                max={mode === "percent" ? 100 : 1000000}
                disabled={disabled}
                aria-label={t("tieredSpeed.thresholdAria", { index: idx + 1 })}
                className={styles.numInput}
                value={Number.isFinite(tier.threshold) ? tier.threshold : ""}
                onChange={(e) => {
                  const val = parseFloat(e.target.value);
                  updateTier(idx, { threshold: Number.isFinite(val) ? val : 0 });
                }}
              />
              <span className={styles.unitTag}>{mode === "percent" ? "%" : "GB"}</span>
              <span className="text-muted-foreground">{isRtl ? "←" : "→"}</span>
              <input
                type="number"
                step={1}
                min={1}
                max={100000}
                disabled={disabled}
                aria-label={t("tieredSpeed.speedAria", { index: idx + 1 })}
                className={styles.numInput}
                value={Number.isFinite(tier.speed_mbps) ? tier.speed_mbps : ""}
                onChange={(e) => {
                  const val = parseInt(e.target.value, 10);
                  updateTier(idx, { speed_mbps: Number.isFinite(val) ? val : 1 });
                }}
              />
              <span className={styles.unitTag}>Mbps</span>
              <button
                type="button"
                className={styles.removeBtn}
                disabled={disabled || tiers.length <= 1}
                onClick={(e) => {
                  e.stopPropagation();
                  removeTier(idx);
                }}
                aria-label={t("tieredSpeed.removeTier")}
                title={t("tieredSpeed.removeTier")}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
          );
        })}
      </div>
    </div>
  );
}
