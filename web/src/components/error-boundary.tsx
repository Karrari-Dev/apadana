"use client";

import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { useI18n } from "@/components/providers/i18n-provider";

interface Props {
  children: ReactNode;
  fallbackTitle?: string;
  retryLabel?: string;
  publicSafe?: boolean;
}

interface InnerProps extends Props {
  defaultTitle: string;
  defaultRetry: string;
  productionDetail: string;
}

interface State {
  error: Error | null;
}

class ErrorBoundaryInner extends Component<InnerProps, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error("UI error boundary:", error, info);
  }

  render() {
    if (this.state.error) {
      const detail = this.props.publicSafe
        ? null
        : process.env.NODE_ENV === "production"
          ? this.props.productionDetail
          : this.state.error.message;
      return (
        <Card className="border-destructive/30">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-destructive">
              <AlertTriangle className="h-5 w-5" />
              {this.props.fallbackTitle ?? this.props.defaultTitle}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            {detail ? <p className="text-sm text-muted-foreground">{detail}</p> : null}
            <Button variant="outline" onClick={() => this.setState({ error: null })}>
              {this.props.retryLabel ?? this.props.defaultRetry}
            </Button>
          </CardContent>
        </Card>
      );
    }
    return this.props.children;
  }
}

export function ErrorBoundary(props: Props) {
  const { t } = useI18n();
  return (
    <ErrorBoundaryInner
      {...props}
      defaultTitle={t("common.somethingWrong")}
      defaultRetry={t("common.tryAgain")}
      productionDetail={t("errors.unknown")}
    />
  );
}
