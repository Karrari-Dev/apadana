import type { QueryClient } from "@tanstack/react-query";
import { usersApi } from "@/lib/api/endpoints";
import { QUERY_STALE_MS } from "@/lib/realtime-config";
import type { User } from "@/types/api";

const FRESH_MS = QUERY_STALE_MS;

export type ProtocolExportKey = "openvpn" | "wireguard" | "anyconnect" | "l2tp";

export type FileExport = {
  kind: "file";
  content: string;
  filename: string;
  qr?: string;
  profiles?: Array<{ filename: string; content: string; qr?: string }>;
  password?: string | null;
};
export type AnyConnectExport = {
  kind: "anyconnect";
  username: string;
  server: string;
  password: string | null;
};
export type L2tpExport = {
  kind: "l2tp";
  username: string;
  server: string;
  password: string | null;
  ipsec_psk: string | null;
  config: string;
  filename: string;
};
export type ExportPayload = FileExport | AnyConnectExport | L2tpExport;

export function userExportNodesKey(userId: number) {
  return ["users", userId, "export-nodes"] as const;
}

export function exportQueryKey(userId: number, protocol: ProtocolExportKey, nodeId: number) {
  return ["users", userId, "export", protocol, nodeId] as const;
}

export async function fetchUserExport(
  protocol: ProtocolExportKey,
  userId: number,
  nodeId: number,
): Promise<ExportPayload> {
  switch (protocol) {
    case "openvpn": {
      const d = await usersApi.exportOpenVpn(userId, nodeId);
      if (d.filename.toLowerCase().endsWith("-udp.ovpn")) {
        try {
          const tcp = await usersApi.exportOpenVpn(userId, nodeId, "tcp");
          return {
            kind: "file",
            content: d.content,
            filename: d.filename,
            password: d.password,
            profiles: [
              { filename: d.filename, content: d.content },
              { filename: tcp.filename, content: tcp.content },
            ],
          };
        } catch {
          return { kind: "file", content: d.content, filename: d.filename, password: d.password };
        }
      }
      return { kind: "file", content: d.content, filename: d.filename, password: d.password };
    }
    case "wireguard": {
      const d = await usersApi.exportWireGuard(userId, nodeId);
      const profiles = (d.profiles ?? []).filter((profile) => profile.content && profile.filename);
      return {
        kind: "file",
        content: d.content,
        filename: d.filename,
        qr: d.qr_payload,
        profiles: profiles.map((profile) => ({
          filename: profile.filename,
          content: profile.content,
          qr: profile.qr_payload,
        })),
      };
    }
    case "anyconnect": {
      const d = await usersApi.exportAnyConnect(userId, nodeId);
      return {
        kind: "anyconnect",
        username: d.username,
        server: d.server,
        password: d.password,
      };
    }
    case "l2tp": {
      const d = await usersApi.exportL2tp(userId, nodeId);
      return {
        kind: "l2tp",
        username: d.username,
        server: d.server,
        password: d.password,
        ipsec_psk: d.ipsec_psk,
        config: d.config,
        filename: d.filename,
      };
    }
  }
}

function enabledProtocols(user: User): ProtocolExportKey[] {
  const keys: ProtocolExportKey[] = [];
  if (user.openvpn_enabled) keys.push("openvpn");
  if (user.wireguard_enabled) keys.push("wireguard");
  if (user.anyconnect_enabled) keys.push("anyconnect");
  if (user.l2tp_ipsec_enabled) keys.push("l2tp");
  return keys;
}

export function prefetchUserExportNodes(client: QueryClient, userId: number): Promise<unknown> {
  return client.prefetchQuery({
    queryKey: userExportNodesKey(userId),
    queryFn: () => usersApi.listNodes(userId),
    staleTime: FRESH_MS,
  });
}

function prefetchProtocol(
  client: QueryClient,
  user: User,
  protocol: ProtocolExportKey,
  nodeId: number,
): Promise<unknown> {
  return client.prefetchQuery({
    queryKey: exportQueryKey(user.id, protocol, nodeId),
    queryFn: () => fetchUserExport(protocol, user.id, nodeId),
    staleTime: FRESH_MS,
  });
}

export function prefetchUserExportData(
  client: QueryClient,
  user: User,
  nodeId?: number,
): Promise<unknown> {
  return prefetchUserExportNodes(client, user.id).then(async () => {
    const assigned = client.getQueryData<Awaited<ReturnType<typeof usersApi.listNodes>>>(
      userExportNodesKey(user.id),
    );
    const targetNodeId = nodeId ?? assigned?.[0]?.id;
    if (!targetNodeId) return;

    const firstProtocol = enabledProtocols(user)[0];
    if (!firstProtocol) return;
    await prefetchProtocol(client, user, firstProtocol, targetNodeId);
  });
}

export function prefetchUserExportAllProtocols(
  client: QueryClient,
  user: User,
  nodeId?: number,
): Promise<unknown> {
  return prefetchUserExportNodes(client, user.id).then(async () => {
    const assigned = client.getQueryData<Awaited<ReturnType<typeof usersApi.listNodes>>>(
      userExportNodesKey(user.id),
    );
    const targetNodeId = nodeId ?? assigned?.[0]?.id;
    if (!targetNodeId) return;

    const protocols = enabledProtocols(user);
    await Promise.allSettled(
      protocols.map((protocol) => prefetchProtocol(client, user, protocol, targetNodeId)),
    );
  });
}
