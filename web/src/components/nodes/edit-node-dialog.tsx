"use client";

import { useEffect, useMemo, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import type { z } from "zod";
import { NodeDialogFieldError, nodeDialogFieldErrorProps } from "./node-dialog-field-error";
import { createNodeAddressSchema } from "./node-dialog-validation";
import { Loader2 } from "lucide-react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { nodesApi } from "@/lib/api/endpoints";
import { useI18n } from "@/components/providers/i18n-provider";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { nodeDisplayName } from "@/lib/node-utils";
import { SettingsProtocolsPanel } from "@/components/settings/settings-protocols-panel";
import shellStyles from "@/components/layout/panel-shell.module.css";
import userStyles from "@/components/users/users.module.css";
import type { Node } from "@/types/api";

const DIALOG_SHELL =
  "!flex app-dialog-max-h min-h-0 w-[calc(100%-1.5rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-3xl top-[max(0.75rem,env(safe-area-inset-top,0px))] translate-y-0 sm:top-1/2 sm:-translate-y-1/2";

const SCROLL_BODY = "min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-5 sm:px-8 sm:py-6";

type FormValues = z.infer<ReturnType<typeof createNodeAddressSchema>>;

export function EditNodeDialog({
  node,
  open,
  onOpenChange,
  onSaved,
}: {
  node: Node | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSaved: () => void;
}) {
  const { t } = useI18n();
  const formSchema = useMemo(() => createNodeAddressSchema(t), [t]);
  const [saving, setSaving] = useState(false);

  const form = useForm<FormValues>({
    resolver: zodResolver(formSchema),
    defaultValues: { customerServerAddress: "" },
  });

  useEffect(() => {
    if (!open || !node) return;
    form.reset({
      customerServerAddress: node.customer_server_address ?? "",
    });
  }, [open, node, form]);

  async function onSubmit(values: FormValues) {
    if (!node) return;
    setSaving(true);
    try {
      const trimmed = values.customerServerAddress?.trim() ?? "";
      await nodesApi.update(node.id, {
        customer_server_address: trimmed || null,
      });
      toast.success(t("nodes.edit.toastSaved"));
      onSaved();
      onOpenChange(false);
    } catch (err) {
      toast.error(err instanceof ApiError ? err.message : t("nodes.edit.toastError"));
    } finally {
      setSaving(false);
    }
  }

  const effective = node?.effective_customer_server_address || node?.public_endpoint || "—";
  const displayName = node ? nodeDisplayName(node) : "";

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent data-users-modal="form" className={`${DIALOG_SHELL} apd-neo-tokens ${shellStyles.dialog} ${userStyles.dialog}`}>
        <DialogHeader className="shrink-0 px-5 pt-5 sm:px-8 sm:pt-6">
          <DialogTitle>{t("nodes.edit.title", { name: displayName })}</DialogTitle>
          <DialogDescription>{t("nodes.edit.description")}</DialogDescription>
        </DialogHeader>
        <div className={SCROLL_BODY}>
          <form noValidate onSubmit={form.handleSubmit(onSubmit)} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="node-server-address">{t("nodes.edit.serverAddress")}</Label>
              <Input
                id="node-server-address"
                placeholder={
                  node?.is_panel_host ? t("nodes.edit.placeholderPanelHost") : t("nodes.edit.placeholderRemote")
                }
                {...nodeDialogFieldErrorProps("node-server-address", form.formState.errors.customerServerAddress?.message, "node-server-address-hint")}
                {...form.register("customerServerAddress")}
              />
              <NodeDialogFieldError id="node-server-address" message={form.formState.errors.customerServerAddress?.message} />
              <p id="node-server-address-hint" className="text-xs text-muted-foreground">
                {t("nodes.edit.hint", { effective })}
              </p>
            </div>
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
                {t("nodes.form.cancel")}
              </Button>
              <Button type="submit" disabled={saving}>
                {saving ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
                {t("nodes.form.save")}
              </Button>
            </div>
          </form>
          {node && !node.is_panel_host ? (
            <div className="mt-4 border-t border-border/60 pt-4">
              <SettingsProtocolsPanel nodeId={node.id} compact />
            </div>
          ) : null}
        </div>
      </DialogContent>
    </Dialog>
  );
}
