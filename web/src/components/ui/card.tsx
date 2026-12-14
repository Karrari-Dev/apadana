import * as React from "react";
import { cn } from "@/lib/utils";

function splitOverflowHidden(className?: string): { clip: boolean; rest?: string } {
  if (!className || !/(^|\s)overflow-hidden(\s|$)/.test(className)) {
    return { clip: false, rest: className };
  }
  const rest = className.replace(/(^|\s)overflow-hidden(\s|$)/g, " ").replace(/\s+/g, " ").trim();
  return { clip: true, rest: rest || undefined };
}

export function Card({ className, children, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  const { clip, rest } = splitOverflowHidden(className);
  return (
    <div
      className={cn("enterprise-card min-w-0 max-w-full text-card-foreground", rest)}
      {...props}
    >
      {clip ? <div className="min-w-0 overflow-hidden rounded-[inherit]">{children}</div> : children}
    </div>
  );
}

export function CardHeader({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("flex flex-col gap-1.5 p-4 pb-3 sm:p-6 sm:pb-3", className)} {...props} />;
}

export function CardTitle({ className, ...props }: React.HTMLAttributes<HTMLHeadingElement>) {
  return (
    <h3 className={cn("min-w-0 break-words text-lg font-semibold tracking-tight text-foreground", className)} {...props} />
  );
}

export function CardDescription({ className, ...props }: React.HTMLAttributes<HTMLParagraphElement>) {
  return <p className={cn("break-words text-sm text-muted-foreground", className)} {...props} />;
}

export function CardContent({ className, ...props }: React.HTMLAttributes<HTMLDivElement>) {
  return <div className={cn("p-4 pt-0 sm:p-6 sm:pt-0", className)} {...props} />;
}
