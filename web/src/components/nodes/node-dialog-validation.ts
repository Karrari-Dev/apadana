import { z } from "zod";
import { panelApiNeedsDomain } from "@/lib/panel-api-address";

type Translate = (key: string) => string;

function sshFields(t: Translate) {
  return z.object({
    sshHost: z.string().trim().min(1, t("nodes.validation.dialog.hostRequired")).max(255, t("nodes.validation.dialog.hostLength")),
    sshPort: z.coerce.number({ invalid_type_error: t("nodes.validation.dialog.port") }).int(t("nodes.validation.dialog.port")).min(1, t("nodes.validation.dialog.port")).max(65535, t("nodes.validation.dialog.port")),
    sshUsername: z.string().trim().min(1, t("nodes.validation.dialog.usernameRequired")).max(64, t("nodes.validation.dialog.usernameLength")),
    authMethod: z.enum(["password", "key"]),
    sshPassword: z.string().optional(),
    sshPrivateKey: z.string().optional(),
  });
}

function sshCredentials(t: Translate, keyPassphrase: boolean, data: z.infer<ReturnType<typeof sshFields>>, ctx: z.RefinementCtx) {
  function flag(key: "sshPassword" | "sshPrivateKey", message: string) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, path: [key], message: t(message) });
  }
  if (data.authMethod === "password") {
    if (!data.sshPassword?.trim()) flag("sshPassword", "nodes.validation.passwordRequired");
    else if (data.sshPassword.length > 1024) flag("sshPassword", "nodes.validation.dialog.passwordLength");
  } else {
    if (!data.sshPrivateKey?.trim()) flag("sshPrivateKey", "nodes.validation.keyRequired");
    else if (data.sshPrivateKey.length > 16000) flag("sshPrivateKey", "nodes.validation.dialog.keyLength");
    if (keyPassphrase && (data.sshPassword?.length ?? 0) > 1024) flag("sshPassword", "nodes.validation.dialog.passphraseLength");
  }
}

export function createMaintainNodeSchema(t: Translate) {
  return sshFields(t).extend({
    panelApiScheme: z.enum(["http", "https"]),
    panelApiAddress: z.string().trim().max(255, t("nodes.validation.dialog.addressLength")).optional(),
  }).superRefine((data, ctx) => {
    sshCredentials(t, false, data, ctx);
    if (panelApiNeedsDomain(data.panelApiScheme, data.panelApiAddress ?? "")) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, path: ["panelApiAddress"], message: t("nodes.ssh.panelApiHttpsNeedsDomain") });
    }
  });
}

export function createRemoveNodeSchema(t: Translate) {
  return sshFields(t).superRefine((data, ctx) => sshCredentials(t, true, data, ctx));
}

export function createNodeAddressSchema(t: Translate) {
  return z.object({
    customerServerAddress: z.string().trim().max(255, t("nodes.validation.dialog.addressLength"))
      .refine((value) => !/[ \n\r\t]/.test(value), t("nodes.validation.dialog.customerAddress")).optional(),
  });
}
