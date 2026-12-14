"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { createRemoveNodeSchema } from "./node-dialog-validation";
import { NodeDialogFieldError, nodeDialogFieldErrorProps } from "./node-dialog-field-error";
import { AlertTriangle, Ban, CheckCircle2, Loader2, XCircle } from "lucide-react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { nodesApi } from "@/lib/api/endpoints";
import { useI18n } from "@/components/providers/i18n-provider";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import shellStyles from "@/components/layout/panel-shell.module.css";
import userStyles from "@/components/users/users.module.css";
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
import { useNodeJobs } from "@/components/nodes/node-job-provider";
import type { Node, NodeProvisionStatus } from "@/types/api";

const POLL_MS = 1200;
const MAX_POLL_ERRORS = 15;

type FormValues = {
  sshHost: string;
  sshPort: number;
  sshUsername: string;
  authMethod: "password" | "key";
  sshPassword?: string;
  sshPrivateKey?: string;
};

type Phase = "form" | "running" | "success" | "failed" | "cancelled";

const DIALOG_SHELL =
  "!flex app-dialog-max-h min-h-0 w-[calc(100%-1.5rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-xl top-[max(0.75rem,env(safe-area-inset-top,0px))] translate-y-0 sm:top-1/2 sm:-translate-y-1/2";

const SCROLL_BODY =
  "min-h-0 min-w-0 flex-1 overflow-y-auto overflow-x-hidden overscroll-contain px-4 py-4 sm:px-6 sm:py-5";

function hostFromNode(node: Node | null): string {
  if (!node) return "";
  try {
    return new URL(node.agent_endpoint).hostname;
  } catch {
    return node.public_endpoint ?? "";
  }
}

export function RemoveNodeDialog({
  node,
  open,
  onOpenChange,
  onRemoved,
}: {
  node: Node | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onRemoved: () => void;
}) {
  const { t } = useI18n();
  const { watchJob, openBusyJob, cancelJob } = useNodeJobs();
  const formSchema = useMemo(() => createRemoveNodeSchema(t), [t]);
  const [phase, setPhase] = useState<Phase>("form");
  const [jobId, setJobId] = useState<string | null>(null);
  const [log, setLog] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [panelOnlyOpen, setPanelOnlyOpen] = useState(false);
  const logRef = useRef<HTMLPreElement>(null);
  const pollRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pollErrorsRef = useRef(0);
  const notifiedRef = useRef(false);
  const generationRef = useRef(0);

  const form = useForm<FormValues>({
    resolver: zodResolver(formSchema),
    defaultValues: {
      sshHost: "",
      sshPort: 22,
      sshUsername: "root",
      authMethod: "password",
      sshPassword: "",
      sshPrivateKey: "",
    },
  });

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
    setPanelOnlyOpen(false);
    notifiedRef.current = false;
    pollErrorsRef.current = 0;
    form.reset({
      sshHost: hostFromNode(node),
      sshPort: 22,
      sshUsername: "root",
      authMethod: "password",
      sshPassword: "",
      sshPrivateKey: "",
    });
  }, [open, node, form]);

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
        setError(err instanceof ApiError ? err.message : t("nodes.remove.pollLost"));
        if (!notifiedRef.current) {
          notifiedRef.current = true;
          onRemoved();
        }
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
        onRemoved();
      }
      return;
    }
    if (status.status === "cancelled") {
      setPhase("cancelled");
      if (!notifiedRef.current) {
        notifiedRef.current = true;
        onRemoved();
      }
      return;
    }
    setPhase("failed");
    setError(status.error ?? t("nodes.remove.failed"));
    if (!notifiedRef.current) {
      notifiedRef.current = true;
      onRemoved();
    }
  }

  async function cancelCurrentJob(id: string) {
    const generation = generationRef.current;
    await cancelJob(id);
    if (generation !== generationRef.current) return;
    void poll(id, generation);
  }

  async function onSubmit(values: FormValues) {
    if (!node) return;
    const generation = ++generationRef.current;
    setSubmitting(true);
    try {
      const started = await nodesApi.decommission(node.id, {
        ssh: {
          host: values.sshHost.trim(),
          port: values.sshPort,
          username: values.sshUsername.trim(),
          auth_method: values.authMethod,
          password: values.sshPassword || undefined,
          private_key: values.authMethod === "key" ? values.sshPrivateKey : undefined,
        },
      });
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
      toast.error(err instanceof ApiError ? err.message : t("nodes.remove.toastStartError"));
    } finally {
      if (generation === generationRef.current) setSubmitting(false);
    }
  }

  async function confirmPanelOnly() {
    if (!node) return;
    const generation = ++generationRef.current;
    setPanelOnlyOpen(false);
    setSubmitting(true);
    try {
      await nodesApi.remove(node.id);
      if (generation !== generationRef.current) return;
      toast.success(t("nodes.remove.toastPanelOnly"));
      onRemoved();
      onOpenChange(false);
    } catch (err) {
      if (generation !== generationRef.current) return;
      toast.error(err instanceof ApiError ? err.message : t("nodes.remove.toastRemoveError"));
    } finally {
      if (generation === generationRef.current) setSubmitting(false);
    }
  }

  const authMethod = form.watch("authMethod");
  const displayName = node ? nodeDisplayName(node) : "";

  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent data-users-modal="form" className={`${DIALOG_SHELL} apd-neo-tokens ${shellStyles.dialog} ${userStyles.dialog}`}>
          <DialogHeader className={userStyles.dialogHeader}>
            <DialogTitle>
              {node ? t("nodes.remove.title", { name: displayName }) : t("nodes.remove.titleGeneric")}
            </DialogTitle>
            <DialogDescription className="leading-relaxed">
              {phase === "form" ? t("nodes.remove.descForm") : t("nodes.remove.descRunning")}
            </DialogDescription>
          </DialogHeader>

          {phase === "form" ? (
            <form
              noValidate onSubmit={form.handleSubmit(onSubmit)}
              className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden"
            >
              <div className={`${SCROLL_BODY} space-y-4`}>
              <div className="flex min-w-0 items-start gap-2 rounded-[12px] bg-[var(--apd-neo-surface)] px-3 py-3 text-sm text-destructive shadow-[var(--apd-neo-field-inset)]">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
                <span className="min-w-0 break-words">{t("nodes.remove.warning")}</span>
              </div>

              <div className={`${userStyles.formPanel} space-y-4`}>
              <div className="grid min-w-0 gap-3 sm:grid-cols-2">
                <div className="min-w-0 space-y-2">
                  <Label htmlFor="rm-ssh-host">{t("nodes.ssh.hostShort")}</Label>
                  <Input id="rm-ssh-host" className="min-w-0" {...nodeDialogFieldErrorProps("rm-ssh-host", form.formState.errors.sshHost?.message)} {...form.register("sshHost")} />
                  <NodeDialogFieldError id="rm-ssh-host" message={form.formState.errors.sshHost?.message} />
                </div>
                <div className="min-w-0 space-y-2">
                  <Label htmlFor="rm-ssh-port">{t("nodes.ssh.port")}</Label>
                  <Input id="rm-ssh-port" type="number" className="min-w-0" {...nodeDialogFieldErrorProps("rm-ssh-port", form.formState.errors.sshPort?.message)} {...form.register("sshPort")} />
                  <NodeDialogFieldError id="rm-ssh-port" message={form.formState.errors.sshPort?.message} />
                </div>
                <div className="min-w-0 space-y-2">
                  <Label htmlFor="rm-ssh-username">{t("nodes.ssh.usernameShort")}</Label>
                  <Input id="rm-ssh-username" className="min-w-0" {...nodeDialogFieldErrorProps("rm-ssh-username", form.formState.errors.sshUsername?.message)} {...form.register("sshUsername")} />
                  <NodeDialogFieldError id="rm-ssh-username" message={form.formState.errors.sshUsername?.message} />
                </div>
              </div>

              <div className="min-w-0 space-y-2">
                <Label htmlFor="rm-ssh-auth-method">{t("nodes.ssh.auth")}</Label>
                <DialogSelect
                  id="rm-ssh-auth-method"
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
                <div className="min-w-0 space-y-2">
                  <Label htmlFor="rm-ssh-password">{t("nodes.ssh.rootPassword")}</Label>
                  <PasswordInput
                    id="rm-ssh-password"
                    type="password"
                    autoComplete="off"
                    className="min-w-0"
                    {...nodeDialogFieldErrorProps("rm-ssh-password", form.formState.errors.sshPassword?.message)}
                    {...form.register("sshPassword")}
                  />
                  <NodeDialogFieldError id="rm-ssh-password" message={form.formState.errors.sshPassword?.message} />
                </div>
              ) : (
                <div className="min-w-0 space-y-2">
                  <Label htmlFor="rm-ssh-key">{t("nodes.ssh.privateKey")}</Label>
                  <textarea
                    id="rm-ssh-key"
                    rows={5}
                    spellCheck={false}
                    className="liquid-field w-full min-w-0 max-w-full px-3 py-2 font-mono text-xs"
                    placeholder={t("nodes.ssh.keyPlaceholder")}
                    {...nodeDialogFieldErrorProps("rm-ssh-key", form.formState.errors.sshPrivateKey?.message)}
                    {...form.register("sshPrivateKey")}
                  />
                  <NodeDialogFieldError id="rm-ssh-key" message={form.formState.errors.sshPrivateKey?.message} />
                  <Label htmlFor="rm-ssh-passphrase">{t("nodes.ssh.passphrase")}</Label>
                  <PasswordInput
                    id="rm-ssh-passphrase"
                    {...nodeDialogFieldErrorProps("rm-ssh-passphrase", form.formState.errors.sshPassword?.message)}
                    placeholder={t("nodes.ssh.passphrase")}
                    type="password"
                    autoComplete="off"
                    className="min-w-0"
                    {...form.register("sshPassword")}
                  />
                  <NodeDialogFieldError id="rm-ssh-passphrase" message={form.formState.errors.sshPassword?.message} />
                </div>
              )}
              </div>
              </div>

              <div className={userStyles.dialogActions}>
                <Button
                  type="button"
                  variant="outline"
                  className="h-auto whitespace-normal px-3 py-2 text-center leading-snug"
                  onClick={() => setPanelOnlyOpen(true)}
                  disabled={submitting}
                >
                  {t("nodes.remove.panelOnly")}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  className="h-auto whitespace-normal px-3 py-2 text-center leading-snug"
                  onClick={() => onOpenChange(false)}
                  disabled={submitting}
                >
                  {t("nodes.form.cancel")}
                </Button>
                <Button type="submit" variant="destructive" data-panel-span className="h-auto whitespace-normal px-3 py-2 text-center leading-snug" disabled={submitting}>
                  {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
                  {t("nodes.remove.wipeRemove")}
                </Button>
              </div>
            </form>
          ) : (
            <div className="flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden">
              <div className={`${SCROLL_BODY} space-y-3`}>
              <div className="flex min-w-0 items-start gap-2 text-sm">
                {phase === "running" && <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-muted-foreground" />}
                {phase === "success" && <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-success" />}
                {phase === "cancelled" && <Ban className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />}
                {phase === "failed" && <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" />}
                <span className="min-w-0 break-words">
                  {phase === "running" && t("nodes.remove.running")}
                  {phase === "success" && t("nodes.remove.success")}
                  {phase === "cancelled" && t("nodes.jobs.cancelled")}
                  {phase === "failed" && (error ?? t("nodes.remove.failed"))}
                </span>
              </div>
              <pre
                ref={logRef}
                className="max-h-[min(calc(var(--app-height)*0.5),20rem)] overflow-x-auto overflow-y-auto overscroll-contain whitespace-pre-wrap break-all rounded-[12px] bg-[var(--apd-neo-surface)] p-3 font-mono text-xs leading-relaxed shadow-[var(--apd-neo-field-inset)]"
              >
                {log || t("nodes.form.waitingOutput")}
              </pre>
              </div>
              <div className={userStyles.dialogActions}>
                {jobId && phase === "running" ? (
                  <Button
                    type="button"
                    variant="ghost"
                    onClick={() => void cancelCurrentJob(jobId)}
                  >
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

      <AlertDialog open={panelOnlyOpen} onOpenChange={setPanelOnlyOpen}>
        <AlertDialogContent className={`apd-neo-tokens ${shellStyles.dialog}`}>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("nodes.remove.panelOnlyTitle")}</AlertDialogTitle>
            <AlertDialogDescription>{t("nodes.remove.panelOnlyDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={submitting}>{t("nodes.form.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={submitting}
              onClick={(e) => {
                e.preventDefault();
                void confirmPanelOnly();
              }}
            >
              {t("nodes.remove.panelOnlyConfirm")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
