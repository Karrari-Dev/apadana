import { describe, expect, it } from "vitest";
import { createMaintainNodeSchema, createNodeAddressSchema, createRemoveNodeSchema } from "./node-dialog-validation";

const t = (key: string) => key;
const ssh = { sshHost: "example.test", sshPort: 22, sshUsername: "root", authMethod: "password", sshPassword: "fixture" };

function problems(result: ReturnType<ReturnType<typeof createRemoveNodeSchema>["safeParse"]>) {
  return result.success ? [] : result.error.issues.map((issue) => [issue.path[0], issue.message]);
}

describe("node dialog validation", () => {
  it("reports each blank SSH field and bad port using its own translation", () => {
    const schema = createRemoveNodeSchema(t);
    expect(problems(schema.safeParse({ ...ssh, sshHost: " ", sshPort: 65536, sshUsername: " ", sshPassword: "" }))).toEqual([
      ["sshHost", "nodes.validation.dialog.hostRequired"],
      ["sshPort", "nodes.validation.dialog.port"],
      ["sshUsername", "nodes.validation.dialog.usernameRequired"],
      ["sshPassword", "nodes.validation.passwordRequired"],
    ]);
  });

  it("requires only the selected credential and accepts an empty optional passphrase", () => {
    const schema = createRemoveNodeSchema(t);
    expect(problems(schema.safeParse({ ...ssh, authMethod: "key", sshPrivateKey: " ", sshPassword: "" }))).toEqual([
      ["sshPrivateKey", "nodes.validation.keyRequired"],
    ]);
    expect(schema.safeParse({ ...ssh, authMethod: "key", sshPrivateKey: "fixture", sshPassword: "" }).success).toBe(true);
    expect(schema.safeParse({ ...ssh, sshPrivateKey: "x".repeat(16001) }).success).toBe(true);
  });

  it("accepts an inherited customer address, but flags invalid explicit input", () => {
    const schema = createNodeAddressSchema(t);
    expect(schema.safeParse({ customerServerAddress: "   " }).success).toBe(true);
    expect(schema.safeParse({ customerServerAddress: "example.test" }).success).toBe(true);
    const bad = schema.safeParse({ customerServerAddress: "example .test" });
    expect(bad.success ? [] : bad.error.issues.map((issue) => issue.message)).toEqual(["nodes.validation.dialog.customerAddress"]);
  });

  it("allows an inherited panel API address and gives HTTPS IPs their existing error message", () => {
    const schema = createMaintainNodeSchema(t);
    expect(schema.safeParse({ ...ssh, panelApiScheme: "https", panelApiAddress: "" }).success).toBe(true);
    expect(problems(schema.safeParse({ ...ssh, panelApiScheme: "https", panelApiAddress: "192.0.2.1" }))).toEqual([
      ["panelApiAddress", "nodes.ssh.panelApiHttpsNeedsDomain"],
    ]);
  });
});

it("links errors and help to the specific invalid field", async () => {
  const { nodeDialogFieldErrorProps } = await import("./node-dialog-field-error");
  expect(nodeDialogFieldErrorProps("ssh-port", "Invalid port", "ssh-port-help")).toEqual({
    "aria-invalid": true,
    "aria-describedby": "ssh-port-help ssh-port-error",
  });
  expect(nodeDialogFieldErrorProps("ssh-host", undefined, "ssh-host-help")).toEqual({
    "aria-invalid": undefined,
    "aria-describedby": "ssh-host-help",
  });
});
