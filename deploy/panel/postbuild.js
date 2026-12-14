#!/usr/bin/env node
/** postbuild: prepare standalone, or bake prefix-bootstrap into static export HTML. */
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const staticUi =
  (process.env.APADANA_STATIC_UI || "").trim() === "1" ||
  (process.env.NEXT_PUBLIC_APADANA_STATIC_UI || "").trim() === "1";

const RESERVED = [
  "api",
  "login",
  "setup",
  "dashboard",
  "users",
  "sessions",
  "nodes",
  "traffic",
  "audit",
  "settings",
  "logs",
  "resellers",
  "api-docs",
  "api-keys",
  "sub",
  "_next",
  "favicon.ico",
];

/** Must match app/web_static._prefix_bootstrap_script — runs before Next hydration. */
function prefixBootstrapScript() {
  return (
    "<script>(function(){try{" +
    "var forced='';" +
    `var reserved=${JSON.stringify(RESERVED)};` +
    "var parts=location.pathname.split('/').filter(Boolean);" +
    "if(!parts.length)return;" +
    "var seg=String(parts[0]||'').toLowerCase();" +
    "var use=forced||((reserved.indexOf(seg)<0)?seg:'');" +
    "if(!use)return;" +
    "var root='/'+use;" +
    "var path=location.pathname;" +
    "if(path!==root&&path!==root+'/'&&path.indexOf(root+'/')!==0)return;" +
    "var stripped=(path===root||path===root+'/')?'/':path.slice(root.length);" +
    "if(!stripped)stripped='/';" +
    "if(stripped!=='/'&&stripped.slice(-1)!=='/')stripped+='/';" +
    "history.replaceState(history.state||{},'',stripped+location.search+location.hash);" +
    "window.__APADANA_PUBLIC_PREFIX__=use;" +
    "}catch(e){}})();</script>"
  );
}

/** Clear stale port-apply handoff before React (fixes blank login after port change). */
function portApplyRecoveryScript() {
  return (
    "<script>(function(){try{" +
    "sessionStorage.removeItem('apadana_rebind_login');" +
    "sessionStorage.removeItem('apadana:chunk-reload-at');" +
    "}catch(e){}})();</script>"
  );
}

/** Recover when cached HTML references deleted JS chunks (common after UI deploy). */
function preReactBootScript() {
  return (
    "<script>(function(){try{" +
    "var k='apadana:html-recover-at';" +
    "window.addEventListener('error',function(ev){" +
    "var m=(ev&&ev.message)||'';" +
    "var t=ev&&ev.target,a=false;" +
    "try{if(t&&String(t.tagName||'').toUpperCase()==='SCRIPT'&&t.src){" +
    "var u=new URL(t.src,location.href);" +
    "a=u.origin===location.origin&&/^\\/_next\\/static\\/.+\\.(?:m?js)$/.test(u.pathname);" +
    "}}catch(e){}" +
    "if(a||/loading chunk|import.*module|ChunkLoadError/i.test(m)){" +
    "if(!sessionStorage.getItem(k)){sessionStorage.setItem(k,String(Date.now()));location.reload();}" +
    "}" +
    "},true);" +
    "setTimeout(function(){" +
    "if(document.querySelector('[data-apadana-boot-loading]')){" +
    "if(!sessionStorage.getItem(k)){sessionStorage.setItem(k,String(Date.now()));location.reload();}" +
    "}" +
    "},5000);" +
    "}catch(e){}})();</script>"
  );
}

function injectNoCacheMeta(raw) {
  const tag =
    '<meta http-equiv="Cache-Control" content="no-cache, no-store, must-revalidate"/>' +
    '<meta http-equiv="Pragma" content="no-cache"/>' +
    '<meta http-equiv="Expires" content="0"/>';
  if (raw.includes('http-equiv="Cache-Control"')) return raw;
  if (raw.includes("<head>")) return raw.replace("<head>", `<head>${tag}`);
  return tag + raw;
}

function injectBootstrap(dir) {
  const boot = prefixBootstrapScript();
  const recovery = portApplyRecoveryScript();
  const preReact = preReactBootScript();
  const marker = "window.__APADANA_PUBLIC_PREFIX__";
  let count = 0;
  function walk(d) {
    for (const name of fs.readdirSync(d)) {
      const full = path.join(d, name);
      const st = fs.statSync(full);
      if (st.isDirectory()) {
        walk(full);
        continue;
      }
      if (!name.endsWith(".html")) continue;
      const rel = path.relative(dir, full).replace(/\\/g, "/");
      if (rel === "sub/_/index.html" || rel.startsWith("sub/_/")) continue;
      let raw = fs.readFileSync(full, "utf8");
      raw = injectNoCacheMeta(raw);
      const isLogin = rel === "login/index.html" || rel.endsWith("/login/index.html");
      const injectHead = (snippet) => {
        if (raw.includes(snippet.slice(0, 40))) return;
        if (raw.includes("<head>")) raw = raw.replace("<head>", `<head>${snippet}`);
        else raw = snippet + raw;
      };
      if (isLogin) injectHead(recovery);
      injectHead(preReact);
      if (raw.includes(marker)) {
        fs.writeFileSync(full, raw);
        continue;
      }
      if (raw.includes("<head>")) {
        raw = raw.replace("<head>", `<head>${boot}`);
      } else {
        raw = boot + raw;
      }
      fs.writeFileSync(full, raw);
      count += 1;
    }
  }
  if (fs.existsSync(dir)) walk(dir);
  console.log(`postbuild: injected prefix bootstrap into ${count} html files`);
}

if (staticUi) {
  const outDir = path.join(__dirname, "..", "..", "web", "out");
  injectBootstrap(outDir);
  const marker = "APADANA_STATIC_UI_ON";
  let foundOn = false;
  function scanJs(dir) {
    if (!fs.existsSync(dir)) return;
    for (const name of fs.readdirSync(dir)) {
      const full = path.join(dir, name);
      const st = fs.statSync(full);
      if (st.isDirectory()) {
        scanJs(full);
        continue;
      }
      if (!name.endsWith(".js")) continue;
      if (fs.readFileSync(full, "utf8").includes(marker)) foundOn = true;
    }
  }
  scanJs(path.join(outDir, "_next", "static", "chunks"));
  if (!foundOn) {
    console.error(
      "postbuild: FATAL — baked marker APADANA_STATIC_UI_ON missing. " +
        "Rebuild with deploy/panel/build-static-ui.js so NEXT_PUBLIC_APADANA_STATIC_UI=1 is set.",
    );
    process.exit(1);
  }
  console.log("postbuild: static UI flag baked OK (APADANA_STATIC_UI_ON)");

  let bakedLoopbackRealtime = false;
  function scanRealtimeOrigin(dir) {
    if (!fs.existsSync(dir)) return;
    for (const name of fs.readdirSync(dir)) {
      const full = path.join(dir, name);
      const st = fs.statSync(full);
      if (st.isDirectory()) {
        scanRealtimeOrigin(full);
        continue;
      }
      if (!name.endsWith(".js")) continue;
      const text = fs.readFileSync(full, "utf8");
      if (text.includes("/api/v1/realtime/") && text.includes("http://127.0.0.1:8000")) {
        bakedLoopbackRealtime = true;
      }
    }
  }
  scanRealtimeOrigin(path.join(outDir, "_next", "static", "chunks"));
  if (bakedLoopbackRealtime) {
    console.error(
      "postbuild: FATAL — realtime WebSocket origin baked to http://127.0.0.1:8000. " +
        "Build with deploy/panel/build-static-ui.js (it isolates .env.local).",
    );
    process.exit(1);
  }
  console.log("postbuild: realtime WS origin not baked to loopback");
  process.exit(0);
}

const script = path.join(__dirname, "prepare-standalone.sh");
const isWin = process.platform === "win32";
const result = isWin
  ? spawnSync("bash", [script, "."], { stdio: "inherit", shell: true })
  : spawnSync("bash", [script, "."], { stdio: "inherit" });
process.exit(result.status === null ? 1 : result.status);
