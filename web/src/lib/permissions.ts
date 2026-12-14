export function hasPermission(permissions: string[] | undefined, scope: string): boolean {
  if (!permissions?.length) return false;
  if (permissions.includes("admin.full")) return true;
  return permissions.includes(scope);
}

export function canAccessLogs(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "logs.read");
}

export function canAccessSettings(permissions: string[] | undefined, role?: string): boolean {
  if (role === "reseller") return true;
  return hasPermission(permissions, "settings.read");
}

export function canWriteSettings(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "settings.write");
}

export function canManageResellers(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "resellers.manage");
}

export function canReadUsers(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "users.read");
}

export function canWriteUsers(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "users.write");
}

export function canReadNodes(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "nodes.read");
}

export function canWriteNodes(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "nodes.write");
}

export function canPurgeLogs(permissions: string[] | undefined): boolean {
  return canAccessLogs(permissions) && canWriteSettings(permissions);
}

export function canReadStats(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "stats.read");
}

export function canReadApiKeys(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "api_keys.read");
}

export function canWriteApiKeys(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "api_keys.write");
}

export function canSaveRawProtocolConfig(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "protocols.config");
}

export function canProvisionNodes(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "nodes.provision");
}

export function canAssignAllUsersToNode(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "nodes.placement");
}

export function canRestartServices(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "nodes.restart");
}

export function canRepairSystem(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "system.repair");
}

export function canCreateBackup(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "backups.create");
}

export function canDownloadBackup(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "backups.download");
}

export function canRestoreBackup(permissions: string[] | undefined): boolean {
  return hasPermission(permissions, "backups.restore") || hasPermission(permissions, "backups.upload");
}

export function canAccessPanelBackup(permissions: string[] | undefined): boolean {
  return canCreateBackup(permissions) || canDownloadBackup(permissions) || canRestoreBackup(permissions);
}
