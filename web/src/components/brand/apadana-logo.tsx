"use client";

import Image from "next/image";
import { cn } from "@/lib/utils";
import logoMark from "../../../public/logo.webp";

const BRAND_NAME = "APADANA";
const BRAND_TAGLINE = "Multi-Protocol VPN";

interface ApadanaLogoProps {
  size?: "sm" | "md" | "lg";
  showText?: boolean;
  stacked?: boolean;
  className?: string;
}

const markHeights = { sm: 44, md: 56, lg: 72 } as const;

export function ApadanaLogo({
  size = "md",
  showText = false,
  stacked = false,
  className,
}: ApadanaLogoProps) {
  const h = markHeights[size];
  const w = h;

  const mark = (
    <Image
      src={logoMark}
      alt=""
      width={w}
      height={h}
      unoptimized
      className="shrink-0 bg-transparent object-contain object-center"
      style={{ width: w, height: h }}
      priority
      aria-hidden
    />
  );

  const text = showText ? (
    <div className="sidebar-label min-w-0 leading-tight">
      <p className="text-[15px] font-semibold tracking-wide text-foreground">{BRAND_NAME}</p>
      <p className="text-[11px] text-muted-foreground">{BRAND_TAGLINE}</p>
    </div>
  ) : null;

  if (stacked) {
    return (
      <div className={cn("flex flex-col items-start gap-2.5", className)}>
        {mark}
        {text}
      </div>
    );
  }

  return (
    <div className={cn("flex min-w-0 items-center gap-3", className)}>
      {mark}
      {text}
    </div>
  );
}
