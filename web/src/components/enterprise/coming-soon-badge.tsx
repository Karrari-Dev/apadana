import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

export function ComingSoonBadge({ className }: { className?: string }) {
  return (
    <Badge variant="secondary" className={cn("text-[10px] uppercase tracking-wider", className)}>
      Coming Soon
    </Badge>
  );
}
