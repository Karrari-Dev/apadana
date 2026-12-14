"use client";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { NodeDialogFieldError, nodeDialogFieldErrorProps } from "./node-dialog-field-error";
import { Label } from "@/components/ui/label";
import { resolvePanelApiAddress, type PanelApiScheme } from "@/lib/panel-api-address";

export function PanelApiAddressFields({
  scheme,
  onSchemeChange,
  addressId,
  addressRegister,
  address,
  addressError,
  t,
}: {
  scheme: PanelApiScheme;
  onSchemeChange: (scheme: PanelApiScheme) => void;
  addressId: string;
  addressRegister: object;
  address: string;
  addressError?: string;
  t: (key: string) => string;
}) {
  const isHttps = scheme === "https";
  const origin = resolvePanelApiAddress(scheme, address, "");

  return (
    <div className="space-y-3">
      <div className="space-y-2">
        <Label>{t("nodes.ssh.panelApiScheme")}</Label>
        <div className="flex flex-wrap gap-2" role="group" aria-label={t("nodes.ssh.panelApiScheme")}>
          {(
            [
              ["http", t("nodes.ssh.panelApiHttp")],
              ["https", t("nodes.ssh.panelApiHttps")],
            ] as const
          ).map(([value, label]) => (
            <Button
              key={value}
              type="button"
              variant="outline"
              aria-pressed={scheme === value}
              data-panel-selected={scheme === value || undefined}
              onClick={() => onSchemeChange(value)}
            >
              {label}
            </Button>
          ))}
        </div>
      </div>
      <div className="space-y-2">
        <Label htmlFor={addressId}>
          {isHttps ? t("nodes.ssh.panelApiHostHttps") : t("nodes.ssh.panelApiHostHttp")}
        </Label>
        <Input
          id={addressId}
          placeholder={
            isHttps
              ? t("nodes.ssh.panelApiPlaceholderHttps")
              : t("nodes.ssh.panelApiPlaceholderHttp")
          }
          dir="ltr"
          autoComplete="off"
          spellCheck={false}
          {...nodeDialogFieldErrorProps(addressId, addressError, addressId + "-hint")}
          {...addressRegister}
        />
        <p id={addressId + "-hint"} className="text-xs leading-relaxed text-muted-foreground">
          {isHttps ? t("nodes.ssh.panelApiHintHttps") : t("nodes.ssh.panelApiHintHttp")}
        </p>
        <p className="text-xs leading-relaxed text-muted-foreground">
          {t("nodes.ssh.panelApiFixedPort")}
          {origin ? <>{" "}<bdi dir="ltr">{origin}</bdi></> : null}
        </p>
        <NodeDialogFieldError id={addressId} message={addressError} />
      </div>
    </div>
  );
}
