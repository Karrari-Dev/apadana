"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { createMaintainNodeSchema } from "./node-dialog-validation";
import { NodeDialogFieldError, nodeDialogFieldErrorProps } from "./node-dialog-field-error";
import { Ban, CheckCircle2, Loader2, XCircle } from "lucide-react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { nodesApi, settingsApi } from "@/lib/api/endpoints";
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
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";
import { DialogSelect } from "@/components/ui/dropdown-select";
import { nodeDisplayName } from "@/lib/node-utils";
import { panelApiDefaults, panelApiHost, panelApiNeedsDomain, resolvePanelApiAddress } from "@/lib/panel-api-address";
import shellStyles from "@/components/layout/panel-shell.module.css";
import userStyles from "@/components/users/users.module.css";
import type { PanelApiScheme } from "@/lib/panel-api-address";
import { PanelApiAddressFields } from "@/components/nodes/panel-api-address-fields";
import { useNodeJobs } from "@/components/nodes/node-job-provider";
import type { Node, NodeProvisionStatus } from "@/types/api";

const DIALOG_SHELL =
  "!flex app-dialog-max-h min-h-0 w-[calc(100%-1.5rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-2xl top-[max(0.75rem,env(safe-area-inset-top,0px))] translate-y-0 sm:top-1/2 sm:-translate-y-1/2";
const SCROLL_BODY = "min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-5 sm:px-8 sm:py-6";
const POLL_MS = 1200;
const MAX_POLL_ERRORS = 15;

type FormValues = {
  sshHost: string;
  sshPort: number;
  sshUsername: string;
  authMethod: "password" | "key";
  sshPassword?: string;
  sshPrivateKey?: string;
  panelApiScheme: PanelApiScheme;
  panelApiAddress?: string;
};

type Phase = "form" | "running" | "success" | "failed" | "cancelled";
export type MaintainAction = "reconnect" | "update_agent";

function hostFromNode(node: Node | null): string {
  if (!node) return "";
  try {
    return new URL(node.agent_endpoint).hostname;
  } catch {
    return node.public_endpoint ?? "";
  }
}

export function MaintainNodeDialog({
  node,
  action,
  open,
  onOpenChange,
  onDone,
}: {
  node: Node | null;
  action: MaintainAction | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onDone: () => void;
}) {
  const { t } = useI18n();
  const { watchJob, openBusyJob, cancelJob } = useNodeJobs();
  const formSchema = useMemo(() => createMaintainNodeSchema(t), [t]);
  const [phase, setPhase] = useState<Phase>("form");
  const [jobId, setJobId] = useState<string | null>(null);
  const [log, setLog] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const logRef = useRef<HTMLPreElement>(null);
  const pollRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pollErrorsRef = useRef(0);
  const notifiedRef = useRef(false);
  const generationRef = useRef(0);

  const isReconnect = action === "reconnect";
  const title = isReconnect ? t("nodes.maintain.reconnectTitle") : t("nodes.maintain.updateTitle");
  const description = isReconnect ? t("nodes.maintain.reconnectDesc") : t("nodes.maintain.updateDesc");

  const panelHostRef = useRef("");

  const form = useForm<FormValues>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      sshHost: "",
      sshPort: 22,
      sshUsername: "root",
      authMethod: "password",
      sshPassword: "",
      sshPrivateKey: "",
      panelApiScheme: "http",
      panelApiAddress: "",
    },
  });

  const { getValues, getFieldState, setValue } = form;
  useEffect(() => {
    if (!open) return;
    let gone = false;
    const browsingHost = typeof window === "undefined" ? "" : panelApiHost(window.location.hostname) ?? "";
    function updateFallback(host: string, scheme: "http" | "https") {
      if (gone) return;
      const prior = panelHostRef.current;
      const address = getValues("panelApiAddress")?.trim();
      panelHostRef.current = host;
      if (!address || address === prior) setValue("panelApiAddress", host);
      if (!getFieldState("panelApiScheme").isDirty) setValue("panelApiScheme", scheme);
    }
    void settingsApi.panel().then((row) => {
      const fallback = panelApiDefaults(row.node_api_url, row.server_address, row.detected_server_address, browsingHost);
      updateFallback(fallback.host, fallback.scheme);
    }).catch(() => updateFallback(browsingHost, window.location.protocol === "https:" ? "https" : "http"));
    return () => {
      gone = true;
    };
  }, [open, getValues, getFieldState, setValue]);

  useEffect(() => {
    generationRef.current += 1;
    if (pollRef.current) {
      clearTimeout(pollRef.current);
      pollRef.current = null;
    }
    setSubmitting(false);
    if (!open) return;
    setPhase("form");
    setJobId(null);
    setLog("");
    setError(null);
    notifiedRef.current = false;
    pollErrorsRef.current = 0;
    form.reset({
      sshHost: hostFromNode(node),
      sshPort: 22,
      sshUsername: "root",
      authMethod: "password",
      sshPassword: "",
      sshPrivateKey: "",
      panelApiScheme: "http",
      panelApiAddress: panelHostRef.current,
    });
  }, [open, node, action, form]);

  useEffect(() => {
    return () => {
      generationRef.current += 1;
      if (pollRef.current) clearTimeout(pollRef.current);
    };
  }, []);

  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight });
  }, [log]);

  function schedulePoll(id: string, generation: number) {
    if (generation !== generationRef.current) return;
    pollRef.current = setTimeout(() => void poll(id, generation), POLL_MS);
  }

  async function poll(id: string, generation: number) {
    if (generation !== generationRef.current) return;
    let status: NodeProvisionStatus;
    try {
      status = await nodesApi.provisionStatus(id);
      if (generation !== generationRef.current) return;
      pollErrorsRef.current = 0;
    } catch (err) {
      if (generation !== generationRef.current) return;
      pollErrorsRef.current += 1;
      if (pollErrorsRef.current >= MAX_POLL_ERRORS) {
        setPhase("failed");
        setError(err instanceof ApiError ? err.message : t("nodes.maintain.pollLost"));
        return;
      }
      schedulePoll(id, generation);
      return;
    }
    setLog(status.log);
    if (status.status === "running") {
      schedulePoll(id, generation);
      return;
    }
    if (status.status === "success") {
      setPhase("success");
      if (!notifiedRef.current) {
        notifiedRef.current = true;
        onDone();
      }
      return;
    }
    if (status.status === "cancelled") {
      setPhase("cancelled");
      return;
    }
    setPhase("failed");
    setError(status.error ?? t("nodes.maintain.failed"));
  }

  async function cancelCurrentJob(id: string) {
    const generation = generationRef.current;
    await cancelJob(id);
    if (generation !== generationRef.current) return;
    void poll(id, generation);
  }

  async function onSubmit(values: FormValues) {
    if (!node || !action) return;
    const generation = ++generationRef.current;
    setSubmitting(true);
    try {
      const ssh = {
        host: values.sshHost.trim(),
        port: values.sshPort,
        username: values.sshUsername.trim(),
        auth_method: values.authMethod,
        password: values.sshPassword || undefined,
        private_key: values.authMethod === "key" ? values.sshPrivateKey : undefined,
      };
      const host = (values.panelApiAddress ?? "").trim() || panelHostRef.current;
      if (panelApiNeedsDomain(values.panelApiScheme, host)) {
        form.setError("panelApiAddress", { message: t("nodes.ssh.panelApiHttpsNeedsDomain") });
        return;
      }
      const origin = resolvePanelApiAddress(values.panelApiScheme, host, "");
      if (!origin) {
        form.setError("panelApiAddress", { message: t("nodes.ssh.panelApiInvalid") });
        return;
      }
      const payload = {
        ssh,
        panel_api_address: origin,
        panel_api_scheme: values.panelApiScheme,
      };
      const started =
        action === "reconnect"
          ? await nodesApi.reconnect(node.id, payload)
          : await nodesApi.updateAgent(node.id, payload);
      if (generation !== generationRef.current) return;
      setPhase("running");
      setJobId(started.job_id);
      watchJob();
      schedulePoll(started.job_id, generation);
    } catch (err) {
      if (generation !== generationRef.current) return;
      if (err instanceof ApiError && err.status === 409 && node) {
        const opened = await openBusyJob({ nodeId: node.id });
        if (generation !== generationRef.current) return;
        if (opened) {
          onOpenChange(false);
          return;
        }
      }
      toast.error(err instanceof ApiError ? err.message : t("nodes.maintain.toastStartError"));
    } finally {
      if (generation === generationRef.current) setSubmitting(false);
    }
  }

  const authMethod = form.watch("authMethod");

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent data-users-modal="form" className={`${DIALOG_SHELL} ${shellStyles.dialog} ${userStyles.dialog}`}>
        <DialogHeader className={userStyles.dialogHeader}>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>
            {node ? (
              <>
                <span className="font-medium text-foreground">{nodeDisplayName(node)}</span>
                {" — "}
                {description}
              </>
            ) : (
              description
            )}
          </DialogDescription>
        </DialogHeader>

        {phase === "form" ? (
          <form className="flex min-h-0 flex-1 flex-col overflow-hidden" noValidate onSubmit={form.handleSubmit(onSubmit)}>
            <div className={`${SCROLL_BODY} space-y-4`}>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5 sm:col-span-2">
                <Label htmlFor="maintain-ssh-host">{t("nodes.maintain.sshHost")}</Label>
                <Input id="maintain-ssh-host" {...nodeDialogFieldErrorProps("maintain-ssh-host", form.formState.errors.sshHost?.message)} {...form.register("sshHost")} />
                <NodeDialogFieldError id="maintain-ssh-host" message={form.formState.errors.sshHost?.message} />
              </div>
              <div className="space-y-1.5 sm:col-span-2">
                <PanelApiAddressFields
                  scheme={form.watch("panelApiScheme")}
                  onSchemeChange={(next) => form.setValue("panelApiScheme", next)}
                  addressId="maintain-panel-api"
                  addressRegister={form.register("panelApiAddress")}
                  address={form.watch("panelApiAddress")?.trim() || panelHostRef.current}
                  addressError={form.formState.errors.panelApiAddress?.message}
                  t={t}
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="maintain-ssh-port">{t("nodes.ssh.portShort")}</Label>
                <Input id="maintain-ssh-port" type="number" {...nodeDialogFieldErrorProps("maintain-ssh-port", form.formState.errors.sshPort?.message)} {...form.register("sshPort")} />
                <NodeDialogFieldError id="maintain-ssh-port" message={form.formState.errors.sshPort?.message} />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="maintain-ssh-user">{t("nodes.ssh.usernameShort")}</Label>
                <Input id="maintain-ssh-user" {...nodeDialogFieldErrorProps("maintain-ssh-user", form.formState.errors.sshUsername?.message)} {...form.register("sshUsername")} />
                <NodeDialogFieldError id="maintain-ssh-user" message={form.formState.errors.sshUsername?.message} />
              </div>
              <div className="space-y-1.5 sm:col-span-2">
                <Label>{t("nodes.ssh.authShort")}</Label>
                <DialogSelect
                  value={authMethod}
                  onValueChange={(v) => {
                    form.setValue("authMethod", v as "password" | "key");
                    form.clearErrors(["sshPassword", "sshPrivateKey"]);
                  }}
                  options={[
                    { value: "password", label: t("nodes.ssh.authPassword") },
                    { value: "key", label: t("nodes.ssh.authKey") },
                  ]}
                />
              </div>
              {authMethod === "password" ? (
                <div className="space-y-1.5 sm:col-span-2">
                  <Label htmlFor="maintain-ssh-pass">{t("nodes.ssh.password")}</Label>
                  <PasswordInput
                    id="maintain-ssh-pass"
                    type="password"
                    autoComplete="new-password"
                    {...nodeDialogFieldErrorProps("maintain-ssh-pass", form.formState.errors.sshPassword?.message)}
                    {...form.register("sshPassword")}
                  />
                  <NodeDialogFieldError id="maintain-ssh-pass" message={form.formState.errors.sshPassword?.message} />
                </div>
              ) : (
                <div className="space-y-1.5 sm:col-span-2">
                  <Label htmlFor="maintain-ssh-key">{t("nodes.ssh.privateKeyShort")}</Label>
                  <textarea
                    id="maintain-ssh-key"
                    className="liquid-field min-h-28 w-full px-3 py-2 font-mono text-xs"
                    {...nodeDialogFieldErrorProps("maintain-ssh-key", form.formState.errors.sshPrivateKey?.message)}
                    {...form.register("sshPrivateKey")}
                  />
                  <NodeDialogFieldError id="maintain-ssh-key" message={form.formState.errors.sshPrivateKey?.message} />
                </div>
              )}
            </div>
            </div>
            <div className={userStyles.dialogActions}>
              <Button type="button" variant="outline" onClick={() => onOpenChange(false)} disabled={submitting}>
                {t("nodes.form.cancel")}
              </Button>
              <Button type="submit" disabled={submitting}>
                {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
                {isReconnect ? t("nodes.maintain.reconnect") : t("nodes.maintain.updateAgent")}
              </Button>
            </div>
          </form>
        ) : (
          <div className={`${SCROLL_BODY} space-y-4`}>
            <div className="flex items-center gap-2 text-sm">
              {phase === "running" && <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />}
              {phase === "success" && <CheckCircle2 className="h-4 w-4 text-success" />}
              {phase === "cancelled" && <Ban className="h-4 w-4 text-muted-foreground" />}
              {phase === "failed" && <XCircle className="h-4 w-4 text-destructive" />}
              <span>
                {phase === "running" &&
                  (isReconnect ? t("nodes.maintain.reconnecting") : t("nodes.maintain.updating"))}
                {phase === "success" &&
                  (isReconnect ? t("nodes.maintain.reconnectSuccess") : t("nodes.maintain.updateSuccess"))}
                {phase === "cancelled" && t("nodes.jobs.cancelled")}
                {phase === "failed" && (error ?? t("nodes.maintain.failed"))}
              </span>
            </div>
            <pre
              ref={logRef}
              className="h-72 overflow-y-auto whitespace-pre-wrap rounded-md log-terminal p-3 font-mono text-xs"
            >
              {log || t("nodes.form.waitingOutput")}
            </pre>
            <div className="flex flex-col-reverse justify-end gap-2 sm:flex-row">
              {jobId && phase === "running" ? (
                <Button type="button" variant="ghost" onClick={() => void cancelCurrentJob(jobId)}>
                  {t("nodes.jobs.cancel")}
                </Button>
              ) : null}
              <Button
                type="button"
                variant={phase === "running" ? "outline" : "default"}
                onClick={() => onOpenChange(false)}
              >
                {phase === "running" ? t("nodes.form.runInBackground") : t("nodes.form.close")}
              </Button>
            </div>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}
