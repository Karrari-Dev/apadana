import { fromDatetimeLocalValue } from "@/lib/user-expiry";
import { speedToApiPayload } from "@/lib/speed-units";
import { volumeToApiPayload } from "@/lib/volume-units";
import type { UserFormValues } from "@/components/users/user-form-dialog";

function optionalCredentialField(value: string | undefined) {
  const trimmed = value?.trim();
  return trimmed ? trimmed : undefined;
}

export function formValuesToUserPayload(
  values: UserFormValues,
  mode: "create" | "edit" = "edit",
  originalBytes?: number | null,
  generatedPasswords = false,
) {
  const volume = volumeToApiPayload(
    values.data_limit_value,
    values.data_limit_unit,
    mode === "edit" ? originalBytes : null,
  );
  const speed = speedToApiPayload(values.speed_limit_value, values.speed_limit_unit);
  const expiry_type = values.expiry_type;
  const expiry_days =
    expiry_type === "duration_days" || expiry_type === "first_connection"
      ? values.expiry_days && values.expiry_days > 0
        ? values.expiry_days
        : null
      : null;
  const expiry_date =
    expiry_type === "fixed"
      ? fromDatetimeLocalValue(values.expiry_date)
      : expiry_type === "none"
        ? null
        : undefined;

  const maxConn =
    values.max_connections != null && values.max_connections > 0 ? values.max_connections : null;

  const openvpn_password = optionalCredentialField(values.openvpn_password);
  const anyconnect_password = optionalCredentialField(values.anyconnect_password);
  const l2tp_password = optionalCredentialField(values.l2tp_password);

  const payload = {
    note: values.note?.trim() ? values.note.trim() : null,
    ...(!generatedPasswords && openvpn_password ? { openvpn_password } : {}),
    ...(!generatedPasswords && anyconnect_password ? { anyconnect_password } : {}),
    ...(!generatedPasswords && l2tp_password ? { l2tp_password } : {}),
    ...volume,
    ...speed,
    max_connections: maxConn,
    expiry_type,
    expiry_days,
    ...(expiry_date !== undefined ? { expiry_date } : {}),
    openvpn_enabled: values.openvpn_enabled,
    wireguard_enabled: values.wireguard_enabled,
    anyconnect_enabled: values.anyconnect_enabled,
    l2tp_ipsec_enabled: values.l2tp_ipsec_enabled,
    node_ids: values.node_ids ?? [],
    ...(values.tiered_speed !== undefined ? { tiered_speed: values.tiered_speed } : {}),
  };

  if (mode === "edit") {
    return { ...payload, is_active: values.is_active };
  }
  return { ...payload, is_active: true };
}
