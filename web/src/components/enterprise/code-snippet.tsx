"use client";

import { CopyButton } from "@/components/enterprise/copy-button";
import { cn } from "@/lib/utils";

interface CodeSnippetProps {
  value: string;
  copied: string;
  title?: string;
  className?: string;
}

export function CodeSnippet({ value, title, copied, className }: CodeSnippetProps) {
  return (
    <div className={cn("min-w-0 max-w-full overflow-hidden rounded-[12px] bg-[var(--apd-neo-surface)] shadow-[var(--apd-neo-field-inset)]", className)}>
      <div className="flex min-w-0 items-center gap-2 px-2.5 py-1 sm:px-3">
        <p className="min-w-0 flex-1 truncate text-xs font-medium text-muted-foreground">{title || "\u00a0"}</p>
        <CopyButton value={value} label={copied} className="shrink-0" />
      </div>
      <pre
        dir="ltr"
        className="max-w-full overflow-x-auto p-3 font-mono text-[11px] leading-relaxed whitespace-pre sm:text-xs"
      >
        {value}
      </pre>
    </div>
  );
}
