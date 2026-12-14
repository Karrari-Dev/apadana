#!/usr/bin/env node

"use strict";

const http = require("http");
const httpProxy = require("http-proxy");

const dir = __dirname;
process.env.NODE_ENV = process.env.NODE_ENV || "production";
process.chdir(dir);

const port = parseInt(process.env.PORT || "3000", 10);
const hostname = process.env.HOSTNAME || "127.0.0.1";
const apiOrigin = (process.env.APADANA_API_ORIGIN || "http://127.0.0.1:8000").replace(/\/$/, "");
const proxyTimeoutMs = parseInt(process.env.APADANA_WS_PROXY_TIMEOUT_MS || "120000", 10);
const maxWsUpgrades = parseInt(process.env.APADANA_WS_MAX_UPGRADES || "64", 10);
const maxHeadBytes = parseInt(process.env.APADANA_WS_MAX_HEAD_BYTES || "8192", 10);

const nextConfig = require("./.next/required-server-files.json").config;
process.env.__NEXT_PRIVATE_STANDALONE_CONFIG = JSON.stringify(nextConfig);

require("next");
const { getRequestHandlers } = require("next/dist/server/lib/start-server");

const wsProxy = httpProxy.createProxyServer({
  ws: true,
  changeOrigin: true,
  proxyTimeout: proxyTimeoutMs > 0 ? proxyTimeoutMs : 120000,
});

let activeWsUpgrades = 0;

wsProxy.on("error", (err, req, socket) => {
  console.error("[panel-server] ws proxy error:", err.message);
  if (socket && !socket.destroyed) {
    socket.destroy();
  }
});

function isRealtimeWsPath(url) {
  const pathname = (url || "").split("?")[0];
  return pathname.startsWith("/api/v1/realtime/");
}

function clientIp(req) {
  const xf = req.headers["x-forwarded-for"];
  if (typeof xf === "string" && xf.trim()) {
    return xf.split(",")[0].trim();
  }
  return req.socket && req.socket.remoteAddress ? String(req.socket.remoteAddress) : "unknown";
}

async function main() {
  let nextRequestHandler = null;
  let nextUpgradeHandler = null;

  const server = http.createServer((req, res) => {
    if (!nextRequestHandler) {
      res.statusCode = 503;
      res.end("Starting…");
      return;
    }
    return nextRequestHandler(req, res);
  });

  server.on("upgrade", (req, socket, head) => {
    if (isRealtimeWsPath(req.url)) {
      if (activeWsUpgrades >= maxWsUpgrades) {
        console.error("[panel-server] ws upgrade rejected: max concurrent", maxWsUpgrades, clientIp(req));
        socket.destroy();
        return;
      }
      if (head && head.length > maxHeadBytes) {
        console.error("[panel-server] ws upgrade rejected: head too large", head.length);
        socket.destroy();
        return;
      }
      activeWsUpgrades += 1;
      const onClose = () => {
        activeWsUpgrades = Math.max(0, activeWsUpgrades - 1);
        socket.off("close", onClose);
        socket.off("error", onClose);
      };
      socket.on("close", onClose);
      socket.on("error", onClose);
      wsProxy.ws(req, socket, head, { target: apiOrigin });
      return;
    }
    if (nextUpgradeHandler) {
      nextUpgradeHandler(req, socket, head);
      return;
    }
    socket.destroy();
  });

  const init = await getRequestHandlers({
    dir,
    port,
    isDev: false,
    hostname,
    minimalMode: false,
    server,
    keepAliveTimeout: parseInt(process.env.KEEP_ALIVE_TIMEOUT || "0", 10) || undefined,
  });

  nextRequestHandler = init.requestHandler;
  nextUpgradeHandler = init.upgradeHandler;

  await new Promise((resolve, reject) => {
    server.on("error", (err) => {
      console.error("[panel-server] server error:", err.message);
      if (!server.listening) {
        reject(err);
      }
    });
    server.listen(port, hostname, () => resolve());
  });

  console.log(
    `[panel-server] listening on ${hostname}:${port} (api=${apiOrigin}, ws realtime proxied, timeout=${proxyTimeoutMs}ms)`,
  );
}

main().catch((err) => {
  console.error("[panel-server] fatal:", err);
  process.exit(1);
});
