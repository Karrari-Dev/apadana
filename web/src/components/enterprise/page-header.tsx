import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

interface PageHeaderProps {
  title: ReactNode;
  description?: string;
  actions?: ReactNode;
  className?: string;
  titleClassName?: string;
}

export function PageHeader({ title, description, actions, className, titleClassName }: PageHeaderProps) {
  return (
    <div
      className={cn(
        "flex min-w-0 flex-col gap-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4",
        className,
      )}
    >
      <div className="min-w-0">
        <h1 className={cn("break-words text-[1.3rem] font-bold tracking-[-0.4px] text-foreground sm:text-2xl", titleClassName)}>{title}</h1>
        {description && (
          <p className="mt-1 max-w-prose break-words text-[0.78rem] text-muted-foreground">{description}</p>
        )}
      </div>
      {actions && (
        <div className="flex min-w-0 w-full flex-wrap items-center gap-2 sm:w-auto sm:shrink-0 sm:justify-end">
          {actions}
        </div>
      )}
    </div>
  );
}
