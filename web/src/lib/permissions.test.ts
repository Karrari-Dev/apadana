import { describe, expect, it } from "vitest";
import {
  canAccessPanelBackup,
  canAssignAllUsersToNode,
  canCreateBackup,
  canProvisionNodes,
  canRepairSystem,
  canRestartServices,
  canSaveRawProtocolConfig,
  canWriteNodes,
  canWriteSettings,
  hasPermission,
} from "./permissions";

const admin = [
  "users.read",
  "users.write",
  "nodes.read",
  "nodes.write",
  "settings.read",
  "settings.write",
  "protocols.config",
  "nodes.provision",
  "nodes.placement",
  "nodes.restart",
  "system.repair",
];

describe("permission helpers", () => {
  it("lets admin.full pass every helper", () => {
    const full = ["admin.full"];
    expect(hasPermission(full, "backups.restore")).toBe(true);
    expect(canAccessPanelBackup(full)).toBe(true);
    expect(canSaveRawProtocolConfig(full)).toBe(true);
    expect(canRestartServices(full)).toBe(true);
    expect(canRepairSystem(full)).toBe(true);
  });

  it("keeps daily admin operations without backup export", () => {
    expect(canWriteSettings(admin)).toBe(true);
    expect(canWriteNodes(admin)).toBe(true);
    expect(canSaveRawProtocolConfig(admin)).toBe(true);
    expect(canProvisionNodes(admin)).toBe(true);
    expect(canAssignAllUsersToNode(admin)).toBe(true);
    expect(canRestartServices(admin)).toBe(true);
    expect(canRepairSystem(admin)).toBe(true);
    expect(canCreateBackup(admin)).toBe(false);
    expect(canAccessPanelBackup(admin)).toBe(false);
  });

  it("does not treat settings.write as a backup or raw-config bypass", () => {
    const coarse = ["settings.write", "nodes.write"];
    expect(canWriteSettings(coarse)).toBe(true);
    expect(canWriteNodes(coarse)).toBe(true);
    expect(canSaveRawProtocolConfig(coarse)).toBe(false);
    expect(canAccessPanelBackup(coarse)).toBe(false);
    expect(canRestartServices(coarse)).toBe(false);
    expect(canProvisionNodes(coarse)).toBe(false);
    expect(canAssignAllUsersToNode(coarse)).toBe(false);
  });
});
