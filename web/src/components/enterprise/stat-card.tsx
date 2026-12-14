import type { LucideIcon } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { cn } from "@/lib/utils";

interface StatCardProps {
  title: string;
  value: string | number;
  icon: LucideIcon;
  loading?: boolean;
  subtitle?: string;
  className?: string;
  iconClassName?: string;
}

export function StatCard({
  title,
  value,
  icon: Icon,
  loading,
  subtitle,
  className,
  iconClassName = "text-info/80",
}: StatCardProps) {
  return (
    <Card className={cn("enterprise-card relative min-w-0 overflow-hidden", className)}>
      <CardHeader data-stat-header className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="pe-2 text-[0.76rem] font-medium text-muted-foreground">{title}</CardTitle>
        <Icon data-stat-icon className={cn("h-4 w-4 shrink-0", iconClassName)} />
      </CardHeader>
      <CardContent data-stat-content>
        {loading ? (
          <Skeleton className="h-8 w-24" />
        ) : (
          <>
            <p className="stat-value">{value}</p>
            {subtitle && <p className="mt-1.5 break-words text-[0.71rem] text-dim">{subtitle}</p>}
          </>
        )}
        <svg className="stat-spark" viewBox="0 0 76 30" aria-hidden>
          <path
            d="M0,22 L13,16 L26,19 L38,8 L51,12 L64,4 L76,7"
            fill="none"
            stroke="currentColor"
            className="text-accent-text"
            strokeWidth="2"
            strokeLinecap="round"
          />
        </svg>
      </CardContent>
    </Card>
  );
}
