import { expect, it, vi } from "vitest";
import { refreshProtocolSettings } from "./protocol-settings-refresh";
import type { ProtocolListResponse, ProtocolSettingsRead } from "@/types/api";
const row = (protocol: "wireguard" | "openvpn", service_status = "active"): ProtocolSettingsRead => ({
  protocol, label: protocol, installed: true, service_status,
  config_path: `/fixture/${protocol}`, config_content: "old",
  port: 51821, applied_port: 51821, port_udp: null, transport: null,
  ports_readonly: [], secondary_config_path: null, secondary_config_content: null,
  can_edit_port: true, can_edit_transport: false,
  ipsec_psk_configured: false, can_edit_ipsec_psk: false,
});
it("loads the full list for initial or ordinary refresh", async () => {
  const all = vi.fn().mockResolvedValue({ protocols: [row("wireguard")] });
  const one = vi.fn();
  await refreshProtocolSettings(() => undefined, all, one);
  expect(all).toHaveBeenCalledOnce(); expect(one).not.toHaveBeenCalled();
});
it("a pending restart does not re-read unrelated config files", async () => {
  const previous = { protocols: [row("wireguard", "activating"), row("openvpn")] };
  const all = vi.fn(); const one = vi.fn().mockResolvedValue(row("wireguard"));
  const result = await refreshProtocolSettings(() => previous, all, one);
  expect(one.mock.calls).toEqual([["wireguard"]]); expect(all).not.toHaveBeenCalled();
  expect(result.protocols[1]).toBe(previous.protocols[1]);
  expect(result.protocols[0].service_status).toBe("active");
});
it("a delayed read cannot overwrite a newer successful port save", async () => {
  let current: ProtocolListResponse = { protocols: [row("wireguard", "activating")] };
  let finish!: (row: ProtocolSettingsRead) => void;
  const read = new Promise<ProtocolSettingsRead>((resolve) => { finish = resolve; });
  const pending = refreshProtocolSettings(() => current, vi.fn(), () => read);
  current = { protocols: [{ ...row("wireguard"), port: 51855, config_content: "new" }] };
  finish(row("wireguard"));
  expect((await pending).protocols[0]).toEqual(current.protocols[0]);
});
it("a failed native read remains an error rather than a successful status", async () => {
  const previous = { protocols: [row("wireguard", "activating")] };
  await expect(refreshProtocolSettings(() => previous, vi.fn(), async () => {
    throw new Error("observation unavailable");
  })).rejects.toThrow("observation unavailable");
});
it("light status replies preserve the saved config and PSK without resetting desired fields", async () => {
  const saved = { ...row("wireguard", "activating"), config_content: "ListenPort = 51855", port: 51855,
    ipsec_psk: "synthetic-private-key" };
  const reply = { ...row("wireguard"), config_content: "", config_path: "", port: 51855,
    applied_port: 51855, ipsec_psk: null };
  const result = await refreshProtocolSettings(() => ({ protocols: [saved] }), vi.fn(), async () => reply);
  expect(result.protocols[0].config_content).toBe(saved.config_content);
  expect(result.protocols[0].ipsec_psk).toBe(saved.ipsec_psk);
  expect(result.protocols[0].applied_port).toBe(51855);
  expect(result.protocols[0].service_status).toBe("active");
});
it("a focus refresh cannot confirm the old listener while a new port is pending", async () => {
  const saved = { ...row("wireguard", "activating"), port: 51855 };
  const result = await refreshProtocolSettings(() => ({ protocols: [saved] }), vi.fn(), async () => row("wireguard"));
  expect(result.protocols[0].service_status).toBe("activating");
  expect(result.protocols[0].port).toBe(51855);
  expect(result.protocols[0].applied_port).toBe(51821);
});
