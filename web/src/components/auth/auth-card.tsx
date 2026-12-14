import type { ReactNode } from "react";
import { ApadanaLogo } from "@/components/brand/apadana-logo";
import { Card, CardContent, CardDescription, CardHeader } from "@/components/ui/card";
import { cn } from "@/lib/utils";
import styles from "@/app/login/login.module.css";

export function AuthCard({
  titleId,
  title,
  description,
  showLogo = true,
  children,
}: {
  titleId: string;
  title: string;
  description?: string;
  showLogo?: boolean;
  children?: ReactNode;
}) {
  const hasForm = children != null;

  return (
    <Card className={cn(styles.authCard, hasForm && styles.authFormCard)} role="region" aria-labelledby={titleId}>
      <CardHeader className="text-center">
        {showLogo ? <ApadanaLogo size="md" className={styles.logo} /> : null}
        <h1 id={titleId} className={styles.authTitle}>{title}</h1>
        {description ? <CardDescription>{description}</CardDescription> : null}
      </CardHeader>
      {hasForm ? <CardContent>{children}</CardContent> : null}
    </Card>
  );
}
