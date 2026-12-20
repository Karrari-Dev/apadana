"use client";

import { useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { Ban, CheckCircle2, Loader2, XCircle } from "lucide-react";
import { toast } from "sonner";
import { ApiError } from "@/lib/api/client";
import { CopyButton } from "@/components/enterprise/copy-button";
import { nodesApi, settingsApi } from "@/lib/api/endpoints";
import { useI18n } from "@/components/providers/i18n-provider";
import { NodeJobOutput } from "@/components/nodes/node-job-output";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { DialogSelect, DialogSelectGroup } from "@/components/ui/dropdown-select";
import { Input } from "@/components/ui/input";
import { PasswordInput } from "@/components/ui/password-input";
import { Label } from "@/components/ui/label";
import { protocolLabel } from "@/lib/protocol-labels";
import { panelApiDefaults, panelApiHost, panelApiNeedsDomain, resolvePanelApiAddress } from "@/lib/panel-api-address";
import type { PanelApiScheme } from "@/lib/panel-api-address";
import { PanelApiAddressFields } from "@/components/nodes/panel-api-address-fields";
import shellStyles from "@/components/layout/panel-shell.module.css";
import userStyles from "@/components/users/users.module.css";
import { useNodeJobs } from "@/components/nodes/node-job-provider";
import type { NodeProvisionProtocol, NodeProvisionStatus, NodeSshIdentity } from "@/types/api";

const PROTOCOL_OPTIONS: NodeProvisionProtocol[] = ["openvpn", "wireguard", "anyconnect", "l2tp"];
const POLL_MS = 1200;
const MAX_POLL_ERRORS = 15;

type FormValues = {
  installMode: "automatic" | "manual";
  name: string;
  region: string;
  protocols: string[];
  openvpnPort: number;
  openvpnTcpPort: number;
  openvpnTransport: "udp" | "tcp" | "both";
  wireguardPort: number;
  anyconnectPort: number;
  anyconnectPortUdp: number;
  sshHost: string;
  sshPort: number;
  sshUsername: string;
  authMethod: "password" | "key";
  sshPassword?: string;
  sshPrivateKey?: string;
  panelApiScheme: PanelApiScheme;
  panelApiAddress?: string;
  assignExistingUsers: boolean;
};

const DEFAULT_VALUES: FormValues = {
  installMode: "automatic",
  name: "",
  region: "",
  protocols: [],
  openvpnPort: 1194,
  openvpnTcpPort: 1195,
  openvpnTransport: "udp",
  wireguardPort: 51821,
  anyconnectPort: 4443,
  anyconnectPortUdp: 4443,
  sshHost: "",
  sshPort: 22,
  sshUsername: "root",
  authMethod: "password",
  sshPassword: "",
  sshPrivateKey: "",
  panelApiScheme: "http",
  panelApiAddress: "",
  assignExistingUsers: false,
};

type Phase = "form" | "identity" | "issued" | "running" | "success" | "failed" | "cancelled";

const DIALOG_SHELL =
  "!flex app-dialog-max-h min-h-0 w-[calc(100%-1.5rem)] flex-col gap-0 overflow-hidden p-0 sm:max-w-2xl top-[max(0.75rem,env(safe-area-inset-top,0px))] translate-y-0 sm:top-1/2 sm:-translate-y-1/2";

const SCROLL_BODY = "min-h-0 flex-1 overflow-y-auto overscroll-contain px-5 py-5 sm:px-8 sm:py-6";

function createAddNodeFormSchema(t: (key: string) => string) {
  const portMessage = t("nodes.validation.portRange");
  const port = z.coerce.number({ invalid_type_error: portMessage }).int(portMessage).min(0, portMessage).max(65535, portMessage);
  return z
    .object({
      installMode: z.enum(["automatic", "manual"]),
      name: z.string().trim().min(1, t("nodes.validation.required")).max(96),
      region: z.string().trim().min(1, t("nodes.validation.required")).max(64),
      protocols: z.array(z.string()).min(1, t("nodes.validation.pickProtocol")),
      openvpnPort: port,
      openvpnTcpPort: port,
      openvpnTransport: z.enum(["udp", "tcp", "both"]),
      wireguardPort: port,
      anyconnectPort: port,
      anyconnectPortUdp: port,
      sshHost: z.string().trim().min(1, t("nodes.validation.required")).max(255),
      sshPort: port.transform((value) => value || DEFAULT_VALUES.sshPort),
      sshUsername: z.string().trim().max(64).transform((value) => value || DEFAULT_VALUES.sshUsername),
      authMethod: z.enum(["password", "key"]),
      sshPassword: z.string().max(1024).optional(),
      sshPrivateKey: z.string().max(16000).optional(),
      panelApiScheme: z.enum(["http", "https"]),
      panelApiAddress: z.string().max(255).optional(),
      assignExistingUsers: z.boolean(),
    })
    .superRefine((data, ctx) => {
      if (panelApiNeedsDomain(data.panelApiScheme, data.panelApiAddress ?? "")) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: t("nodes.ssh.panelApiHttpsNeedsDomain"),
          path: ["panelApiAddress"],
        });
      }
      if (data.installMode === "manual") return;
      if (data.authMethod === "password" && !data.sshPassword?.trim()) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: t("nodes.validation.passwordRequired"),
          path: ["sshPassword"],
        });
      }
      if (data.authMethod === "key" && !data.sshPrivateKey?.trim()) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: t("nodes.validation.keyRequired"),
          path: ["sshPrivateKey"],
        });
      }
    });
}

function Section({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <section className={`${userStyles.formPanel} space-y-4`}>
      <div className="space-y-1">
        <h3 className="text-sm font-semibold tracking-tight">{title}</h3>
        {description ? <p className="text-xs leading-relaxed text-muted-foreground">{description}</p> : null}
      </div>
      <div className="space-y-4">{children}</div>
    </section>
  );
}

function Field({
  id,
  label,
  hint,
  error,
  children,
}: {
  id?: string;
  label: string;
  hint?: string;
  error?: string;
  children: ReactNode;
}) {
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{label}</Label>
      {children}
      {hint ? <p className="text-xs text-muted-foreground">{hint}</p> : null}
      {error ? <p id={id ? id + "-error" : undefined} role="alert" className="text-xs text-destructive">{error}</p> : null}
    </div>
  );
}

function nodeErrorProps(id: string, error?: string) {
  return { "aria-invalid": Boolean(error), "aria-describedby": error ? id + "-error" : undefined };
}

function ProtocolPortsBlock({
  selectedProtocols,
  openvpnTransport,
  onOpenvpnTransport,
  register,
  errors,
  t,
}: {
  selectedProtocols: string[];
  openvpnTransport: "udp" | "tcp" | "both";
  onOpenvpnTransport: (v: "udp" | "tcp" | "both") => void;
  register: ReturnType<typeof useForm<FormValues>>["register"];
  errors: ReturnType<typeof useForm<FormValues>>["formState"]["errors"];
  t: (key: string) => string;
}) {
  const showOpenVpn = selectedProtocols.includes("openvpn");
  const showWireGuard = selectedProtocols.includes("wireguard");
  const showAnyConnect = selectedProtocols.includes("anyconnect");
  const showL2tp = selectedProtocols.includes("l2tp");

  if (!showOpenVpn && !showWireGuard && !showAnyConnect && !showL2tp) {
    return null;
  }

  return (
    <div className="space-y-4">
      <p className="text-sm font-medium">{t("nodes.add.protocolPorts")}</p>

      {showOpenVpn ? (
        <div className="space-y-3">
          <p className="text-sm font-medium">{protocolLabel("openvpn")}</p>
          <div className="grid gap-3">
            <Field id="ovpn-port" label={t("nodes.add.openvpnPort")} error={errors.openvpnPort?.message}>
              <Input id="ovpn-port" {...nodeErrorProps("ovpn-port", errors.openvpnPort?.message)} type="number" inputMode="numeric" {...register("openvpnPort")} />
            </Field>
            {openvpnTransport === "both" ? (
              <Field id="ovpn-tcp-port" label={t("nodes.add.openvpnTcpPort")} error={errors.openvpnTcpPort?.message}>
                <Input id="ovpn-tcp-port" {...nodeErrorProps("ovpn-tcp-port", errors.openvpnTcpPort?.message)} type="number" inputMode="numeric" {...register("openvpnTcpPort")} />
              </Field>
            ) : null}
            <Field id="ovpn-transport" label={t("nodes.add.openvpnTransport")}>
              <DialogSelect
                id="ovpn-transport"
                portalled={false}
                value={openvpnTransport}
                onValueChange={(v) => onOpenvpnTransport(v as "udp" | "tcp" | "both")}
                options={[
                  { value: "udp", label: "UDP" },
                  { value: "tcp", label: "TCP" },
                  { value: "both", label: t("settingsProtocols.transportBoth") },
                ]}
              />
            </Field>
          </div>
        </div>
      ) : null}

      {showWireGuard ? (
        <div className="space-y-3">
          <p className="text-sm font-medium">{protocolLabel("wireguard")}</p>
          <Field id="wg-port" label={t("nodes.add.wireguardPort")} error={errors.wireguardPort?.message}>
            <Input
              id="wg-port" {...nodeErrorProps("wg-port", errors.wireguardPort?.message)}
              type="number"
              inputMode="numeric"
              className="w-full sm:max-w-[12rem]"
              {...register("wireguardPort")}
            />
          </Field>
        </div>
      ) : null}

      {showAnyConnect ? (
        <div className="space-y-3">
          <p className="text-sm font-medium">{protocolLabel("anyconnect")}</p>
          <div className="grid gap-3">
            <Field id="ac-port-tcp" label={t("nodes.add.anyconnectTcp")} error={errors.anyconnectPort?.message}>
              <Input id="ac-port-tcp" {...nodeErrorProps("ac-port-tcp", errors.anyconnectPort?.message)} type="number" inputMode="numeric" {...register("anyconnectPort")} />
            </Field>
            <Field id="ac-port-udp" label={t("nodes.add.anyconnectUdp")} error={errors.anyconnectPortUdp?.message}>
              <Input
                id="ac-port-udp" {...nodeErrorProps("ac-port-udp", errors.anyconnectPortUdp?.message)}
                type="number"
                inputMode="numeric"
                {...register("anyconnectPortUdp")}
              />
            </Field>
          </div>
        </div>
      ) : null}

      {showL2tp ? (
        <p className="text-xs text-muted-foreground">{t("nodes.add.l2tpFixedPorts")}</p>
      ) : null}
    </div>
  );
}

export function AddNodeDialog({
  open,
  onOpenChange,
  onProvisioned,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onProvisioned: () => void;
}) {
  const { t } = useI18n();
  const { watchJob, openBusyJob, cancelJob } = useNodeJobs();
  const formSchema = useMemo(() => createAddNodeFormSchema(t), [t]);
  const [phase, setPhase] = useState<Phase>("form");
  const [jobId, setJobId] = useState<string | null>(null);
  const [log, setLog] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [identityConfirmation, setIdentityConfirmation] = useState<{values: FormValues; identity: NodeSshIdentity} | null>(null);
  const [issued, setIssued] = useState<{ token: string; command: string } | null>(null);
  const logRef = useRef<HTMLPreElement>(null);
  const pollRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const pollErrorsRef = useRef(0);
  const notifiedRef = useRef(false);
  const generationRef = useRef(0);
  const panelHostRef = useRef("");

  const form = useForm<FormValues>({
    resolver: zodResolver(formSchema),
    defaultValues: DEFAULT_VALUES,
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

  function panelAddress(values: FormValues): string | null {
    const host = (values.panelApiAddress ?? "").trim() || panelHostRef.current;
    if (panelApiNeedsDomain(values.panelApiScheme, host)) {
      form.setError("panelApiAddress", { message: t("nodes.ssh.panelApiHttpsNeedsDomain") });
      return null;
    }
    const origin = resolvePanelApiAddress(values.panelApiScheme, host, "");
    if (!origin) form.setError("panelApiAddress", { message: t("nodes.ssh.panelApiInvalid") });
    return origin ?? null;
  }

  useEffect(() => {
    generationRef.current += 1;
    if (pollRef.current) {
      clearTimeout(pollRef.current);
      pollRef.current = null;
    }
    setSubmitting(false);
    setIdentityConfirmation(null);
    setIssued(null);
    if (!open) return;
    setPhase("form");
    setJobId(null);
    setLog("");
    setError(null);
    notifiedRef.current = false;
    pollErrorsRef.current = 0;
    form.reset({ ...DEFAULT_VALUES, panelApiAddress: panelHostRef.current });
  }, [open, form]);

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
        setError(err instanceof ApiError ? err.message : t("nodes.add.pollLost"));
        if (!notifiedRef.current) {
          notifiedRef.current = true;
          onProvisioned();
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
        onProvisioned();
      }
      return;
    }
    if (status.status === "cancelled") {
      setPhase("cancelled");
      if (!notifiedRef.current) {
        notifiedRef.current = true;
        onProvisioned();
      }
      return;
    }
    setPhase("failed");
    setError(status.error ?? t("nodes.add.failed"));
    if (!notifiedRef.current) {
      notifiedRef.current = true;
      onProvisioned();
    }
  }

  async function cancelCurrentJob(id: string) {
    const generation = generationRef.current;
    await cancelJob(id);
    if (generation !== generationRef.current) return;
    void poll(id, generation);
  }

  async function startManual(values: FormValues) {
    const address = panelAddress(values);
    if (address == null) return;
    const generation = ++generationRef.current;
    setSubmitting(true);
    try {
      const result = await nodesApi.manual({
        name: values.name.trim(),
        region: values.region.trim(),
        address: values.sshHost.trim(),
        panel_api_address: address,
        protocols: values.protocols as NodeProvisionProtocol[],
        openvpn_port: values.openvpnPort,
        ...(values.openvpnTransport === "both" ? { openvpn_tcp_port: values.openvpnTcpPort } : {}),
        openvpn_transport: values.openvpnTransport,
        wireguard_port: values.wireguardPort,
        anyconnect_port: values.anyconnectPort,
        anyconnect_port_udp: values.anyconnectPortUdp,
      });
      if (generation !== generationRef.current) return;
      setIssued({ token: result.token, command: result.command });
      setPhase("issued");
      onProvisioned();
    } catch (err) {
      if (generation !== generationRef.current) return;
      toast.error(err instanceof ApiError ? err.message : t("nodes.validation.required"));
    } finally {
      if (generation === generationRef.current) setSubmitting(false);
    }
  }

  async function onSubmit(values: FormValues) {
    if (values.installMode === "manual") {
      await startManual(values);
      return;
    }
    if (panelAddress(values) == null) return;
    const generation = ++generationRef.current;
    setSubmitting(true);
    try {
      const identity = await nodesApi.sshIdentity({host: values.sshHost.trim(), port: values.sshPort});
      if (generation !== generationRef.current) return;
      if (identity.changed) {
        setIdentityConfirmation({values, identity});
        setPhase("identity");
      } else {
        await startProvision(values, identity);
      }
    } catch (err) {
      if (generation !== generationRef.current) return;
      toast.error(err instanceof ApiError ? err.message : t("nodes.sshIdentity.checkFailed"));
    } finally {
      if (generation === generationRef.current) setSubmitting(false);
    }
  }

  async function startProvision(values: FormValues, identity: NodeSshIdentity) {
    const address = panelAddress(values);
    if (address == null) return;
    const generation = ++generationRef.current;
    setSubmitting(true);
    try {
      const started = await nodesApi.provision({
        name: values.name.trim(),
        region: values.region.trim(),
        protocols: values.protocols as NodeProvisionProtocol[],
        openvpn_port: values.openvpnPort,
        ...(values.openvpnTransport === "both" ? { openvpn_tcp_port: values.openvpnTcpPort } : {}),
        openvpn_transport: values.openvpnTransport,
        wireguard_port: values.wireguardPort,
        anyconnect_port: values.anyconnectPort,
        anyconnect_port_udp: values.anyconnectPortUdp,
        panel_api_address: address,
        panel_api_scheme: values.panelApiScheme,
        assign_existing_users: values.assignExistingUsers,
        ssh: {
          host_key_fingerprint: identity.fingerprint,
          ...(identity.changed ? {replace_host_key_fingerprints: identity.previous_fingerprints} : {}),
          host: values.sshHost.trim(),
          port: values.sshPort,
          username: values.sshUsername.trim(),
          auth_method: values.authMethod,
          password: values.sshPassword || undefined,
          private_key: values.authMethod === "key" ? values.sshPrivateKey : undefined,
        },
      });
      if (generation !== generationRef.current) return;
      setIdentityConfirmation(null);
      setJobId(started.job_id);
      setPhase("running");
      watchJob();
      schedulePoll(started.job_id, generation);
    } catch (err) {
      if (generation !== generationRef.current) return;
      if (err instanceof ApiError && err.status === 409) {
        const opened = await openBusyJob({ preferKind: "provision" });
        if (generation !== generationRef.current) return;
        if (opened) {
          onOpenChange(false);
          return;
        }
      }
      toast.error(err instanceof ApiError ? err.message : t("nodes.add.toastStartError"));
    } finally {
      if (generation === generationRef.current) setSubmitting(false);
    }
  }

  function toggleProtocol(protocol: string, checked: boolean) {
    const current = form.getValues("protocols");
    form.setValue(
      "protocols",
      checked ? [...current, protocol] : current.filter((p) => p !== protocol),
      { shouldValidate: true },
    );
  }

  const installMode = form.watch("installMode");
  const authMethod = form.watch("authMethod");
  const selectedProtocols = form.watch("protocols");
  const openvpnTransport = form.watch("openvpnTransport");
  const panelApiScheme = form.watch("panelApiScheme");
  const assignExistingUsers = form.watch("assignExistingUsers");
  const errors = form.formState.errors;

  function handleClose() {
    onOpenChange(false);
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent data-users-modal="form" className={`${DIALOG_SHELL} apd-neo-tokens ${shellStyles.dialog} ${userStyles.dialog}`}>
        <DialogHeader className={userStyles.dialogHeader}>
          <DialogTitle className="text-xl">{t("nodes.add.title")}</DialogTitle>
          <DialogDescription className="text-sm leading-relaxed">
            {phase === "issued"
              ? t("nodes.manualHint")
              : phase === "form"
                ? installMode === "manual" ? t("nodes.manualHint") : t("nodes.add.descForm")
                : t("nodes.add.descRunning")}
          </DialogDescription>
        </DialogHeader>

        {phase === "identity" && identityConfirmation ? (
          <div className={SCROLL_BODY}>
            <p className="font-medium">{t("nodes.sshIdentity.changed")}</p>
            <p className="mt-2 text-sm text-muted-foreground">{t("nodes.sshIdentity.rebuilt")}</p>
            <p dir="ltr" className="my-3 break-all font-mono text-sm">{identityConfirmation.identity.host}:{identityConfirmation.identity.port}</p>
            <details className="mb-5 text-sm">
              <summary className="cursor-pointer">{t("nodes.sshIdentity.details")}</summary>
              <p className="mt-3">{t("nodes.sshIdentity.previous")}</p>
              <pre dir="ltr" className="select-text whitespace-pre-wrap break-all">{identityConfirmation.identity.previous_fingerprints.join("\n")}</pre>
              <p className="mt-3">{t("nodes.sshIdentity.current")}</p>
              <pre dir="ltr" className="select-text whitespace-pre-wrap break-all">{identityConfirmation.identity.fingerprint}</pre>
            </details>
            <div className="flex justify-end gap-3">
              <Button type="button" variant="outline" disabled={submitting} onClick={() => {setIdentityConfirmation(null); setPhase("form");}}>{t("common.cancel")}</Button>
              <Button type="button" disabled={submitting} onClick={() => startProvision(identityConfirmation.values, identityConfirmation.identity)}>{t("nodes.sshIdentity.confirm")}</Button>
            </div>
          </div>
        ) : phase === "issued" && issued ? (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className={`${SCROLL_BODY} space-y-4`}>
              <div className="space-y-2 rounded-[12px] bg-[var(--apd-neo-surface)] p-3 shadow-[var(--apd-neo-field-inset)]">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-xs text-muted-foreground">{t("nodes.manualCommand")}</p>
                  <CopyButton value={issued.command} label={t("common.copied")} />
                </div>
                <pre dir="ltr" className="max-h-48 overflow-auto whitespace-pre-wrap break-all font-mono text-sm">{issued.command}</pre>
              </div>
              <div className="space-y-2 rounded-[12px] bg-[var(--apd-neo-surface)] p-3 shadow-[var(--apd-neo-field-inset)]">
                <div className="flex items-center justify-between gap-2">
                  <p className="text-xs text-muted-foreground">{t("nodes.manualToken")}</p>
                  <CopyButton value={issued.token} label={t("common.copied")} />
                </div>
                <pre dir="ltr" className="max-h-24 overflow-auto whitespace-pre-wrap break-all font-mono text-sm">{issued.token}</pre>
              </div>
            </div>
            <div className={userStyles.dialogActions}>
              <Button type="button" data-panel-span onClick={handleClose}>{t("nodes.form.close")}</Button>
            </div>
          </div>
        ) : phase === "form" ? (
          <form
            onSubmit={form.handleSubmit(onSubmit)}
            className="flex min-h-0 flex-1 flex-col overflow-hidden"
          >
            <DialogSelectGroup>
              <div className={SCROLL_BODY}>
                <div className="space-y-5">
                  <div className="flex flex-wrap gap-2" role="group" aria-label={t("nodes.add.title")}>
                    <Button
                      type="button"
                      variant="outline"
                      aria-pressed={installMode === "automatic"}
                      data-panel-selected={installMode === "automatic" || undefined}
                      onClick={() => form.setValue("installMode", "automatic")}
                    >
                      {t("nodes.add.modeAutomatic")}
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      aria-pressed={installMode === "manual"}
                      data-panel-selected={installMode === "manual" || undefined}
                      onClick={() => form.setValue("installMode", "manual")}
                    >
                      {t("nodes.add.modeManual")}
                    </Button>
                  </div>
                  <Section title={t("nodes.add.sectionDetails")}>
                    <div className="grid gap-4 sm:grid-cols-2">
                      <Field id="node-name" label={t("nodes.add.nodeName")} error={errors.name?.message}>
                        <Input
                          id="node-name" {...nodeErrorProps("node-name", errors.name?.message)}
                          placeholder={t("nodes.add.nodeNamePlaceholder")}
                          {...form.register("name")}
                        />
                      </Field>
                      <Field id="node-region" label={t("nodes.region")} error={errors.region?.message}>
                        <Input
                          id="node-region" {...nodeErrorProps("node-region", errors.region?.message)}
                          placeholder={t("nodes.add.regionPlaceholder")}
                          {...form.register("region")}
                        />
                      </Field>
                    </div>
                  </Section>

                  <Section
                    title={installMode === "manual" ? t("nodes.add.sectionServer") : t("nodes.add.sectionSsh")}
                    description={installMode === "manual" ? undefined : t("nodes.add.sectionSshDesc")}
                  >
                    <Field id="ssh-host" label={t("nodes.ssh.host")} error={errors.sshHost?.message}>
                      <Input id="ssh-host" {...nodeErrorProps("ssh-host", errors.sshHost?.message)} placeholder="203.0.113.9" {...form.register("sshHost")} />
                    </Field>

                    <PanelApiAddressFields
                      scheme={panelApiScheme}
                      onSchemeChange={(next) => form.setValue("panelApiScheme", next)}
                      addressId="panel-api-address"
                      addressRegister={form.register("panelApiAddress")}
                      address={form.watch("panelApiAddress")?.trim() || panelHostRef.current}
                      addressError={errors.panelApiAddress?.message}
                      t={t}
                    />

                    {installMode === "automatic" ? <>
                    <div className="grid grid-cols-2 gap-3 sm:max-w-md">
                      <Field id="ssh-port" label={t("nodes.ssh.port")} error={errors.sshPort?.message}>
                        <Input id="ssh-port" {...nodeErrorProps("ssh-port", errors.sshPort?.message)} type="number" inputMode="numeric" {...form.register("sshPort")} />
                      </Field>
                      <Field id="ssh-username" label={t("nodes.ssh.username")} error={errors.sshUsername?.message}>
                        <Input id="ssh-username" {...nodeErrorProps("ssh-username", errors.sshUsername?.message)} {...form.register("sshUsername")} />
                      </Field>
                    </div>

                    <Field id="ssh-auth-method" label={t("nodes.ssh.auth")}>
                      <DialogSelect
                        id="ssh-auth-method"
                        portalled={false}
                        value={authMethod}
                        onValueChange={(v) => form.setValue("authMethod", v as "password" | "key")}
                        options={[
                          { value: "password", label: t("nodes.ssh.authPassword") },
                          { value: "key", label: t("nodes.ssh.authKey") },
                        ]}
                      />
                    </Field>

                    {authMethod === "password" ? (
                      <Field
                        id="ssh-password"
                        label={t("nodes.ssh.rootPassword")}
                        error={errors.sshPassword?.message}
                      >
                        <PasswordInput
                          id="ssh-password"
                          type="password"
                          autoComplete="off"
                          {...form.register("sshPassword")}
                        />
                      </Field>
                    ) : (
                      <div className="space-y-4">
                        <Field
                          id="ssh-key"
                          label={t("nodes.ssh.privateKey")}
                          error={errors.sshPrivateKey?.message}
                        >
                          <textarea
                            id="ssh-key"
                            rows={5}
                            spellCheck={false}
                            className="liquid-field w-full resize-y px-3 py-2.5 font-mono text-sm"
                            placeholder={t("nodes.ssh.keyPlaceholder")}
                            {...form.register("sshPrivateKey")}
                          />
                        </Field>
                        <Field
                          id="ssh-passphrase"
                          label={t("nodes.ssh.passphrase")}
                          hint={t("nodes.ssh.passphraseHint")}
                        >
                          <PasswordInput
                            id="ssh-passphrase"
                            type="password"
                            autoComplete="off"
                            {...form.register("sshPassword")}
                          />
                        </Field>
                      </div>
                    )}
                    </> : null}
                  </Section>

                  <Section
                    title={t("nodes.add.sectionProtocols")}
                    description={t("nodes.add.sectionProtocolsDesc")}
                  >
                    <div className="grid grid-cols-1 gap-2.5">
                      {PROTOCOL_OPTIONS.map((protocol) => (
                        <label
                          key={protocol}
                          className="flex min-h-11 cursor-pointer items-center gap-2.5 rounded-[12px] bg-[var(--apd-neo-surface)] px-3 py-2.5 text-sm shadow-[var(--apd-neo-field-inset)]"
                        >
                          <Checkbox
                            checked={selectedProtocols.includes(protocol)}
                            onCheckedChange={(v) => toggleProtocol(protocol, v === true)}
                          />
                          <span className="truncate">{protocolLabel(protocol)}</span>
                        </label>
                      ))}
                    </div>
                    {errors.protocols ? (
                      <p className="text-xs text-destructive">{errors.protocols.message}</p>
                    ) : null}

                    <ProtocolPortsBlock
                      selectedProtocols={selectedProtocols}
                      openvpnTransport={openvpnTransport}
                      onOpenvpnTransport={(v) => form.setValue("openvpnTransport", v)}
                      register={form.register}
                      errors={errors}
                      t={t}
                    />
                  </Section>

                  {installMode === "automatic" ? <Section title={t("nodes.add.sectionUsers")}>
                    <label className="flex cursor-pointer items-start gap-3 rounded-[12px] bg-[var(--apd-neo-surface)] px-3 py-3 text-sm shadow-[var(--apd-neo-field-inset)]">
                      <Checkbox
                        className="mt-0.5"
                        checked={assignExistingUsers}
                        onCheckedChange={(v) => form.setValue("assignExistingUsers", v === true)}
                      />
                      <span className="min-w-0 font-medium">{t("nodes.add.assignExistingUsers")}</span>
                    </label>
                  </Section> : null}
                </div>
              </div>
            </DialogSelectGroup>

            <div className={userStyles.dialogActions}>
              <Button
                type="button"
                variant="outline"
                onClick={handleClose}
                disabled={submitting}
              >
                {t("nodes.form.cancel")}
              </Button>
              <Button type="submit" disabled={submitting}>
                {submitting ? <Loader2 className="h-4 w-4 animate-spin" /> : null}
                {installMode === "manual" ? t("nodes.manualInstall") : t("nodes.add.submit")}
              </Button>
            </div>
          </form>
        ) : (
          <div className="flex min-h-0 flex-1 flex-col overflow-hidden">
            <div className={`${SCROLL_BODY} space-y-3`}>
              <div className="flex items-start gap-2 text-sm">
                {phase === "running" ? (
                  <Loader2 className="mt-0.5 h-4 w-4 shrink-0 animate-spin text-muted-foreground" />
                ) : null}
                {phase === "success" ? (
                  <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-success" />
                ) : null}
                {phase === "cancelled" ? (
                  <Ban className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />
                ) : null}
                {phase === "failed" ? (
                  <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" />
                ) : null}
                <span className="min-w-0 break-words">
                  {phase === "running" && t("nodes.add.running")}
                  {phase === "success" && t("nodes.add.success")}
                  {phase === "cancelled" && t("nodes.jobs.cancelled")}
                  {phase === "failed" && (error ?? t("nodes.add.failed"))}
                </span>
              </div>
              <NodeJobOutput outputRef={logRef} log={log} waiting={t("nodes.form.waitingOutput")} />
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
              {jobId && phase !== "running" ? (
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => setPhase("form")}
                >
                  {t("nodes.add.addAnother")}
                </Button>
              ) : null}
              <Button
                type="button"
                variant={phase === "running" ? "outline" : "default"}
                onClick={handleClose}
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
