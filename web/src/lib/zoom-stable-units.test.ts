import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

const SRC = path.resolve(__dirname, "..");

const SKIP = new Set(["zoom-stable-units.test.ts", "app-viewport.test.ts"]);

const FORBIDDEN: { re: RegExp; msg: string }[] = [
  { re: /100vw/, msg: "100vw (use --app-layout-width)" },
  { re: /\d+dvh/, msg: "dvh unit (use --app-height)" },
  { re: /\bh-dvh\b/, msg: "h-dvh" },
  { re: /\bmin-h-screen\b/, msg: "min-h-screen" },
  { re: /\bh-screen\b/, msg: "h-screen" },
  { re: /\bw-screen\b/, msg: "w-screen" },
  { re: /\b100vh\b/, msg: "100vh" },
  { re: /min-\[\d+(?:px|rem|em)\]:/, msg: "min-[N] media variant (use @container)" },
];

function walk(dir: string, files: string[], skip: Set<string> = SKIP) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full, files, skip);
      continue;
    }
    if (/\.(tsx|ts|css)$/.test(entry.name) && !skip.has(entry.name)) files.push(full);
  }
}

function stripComments(text: string, file: string): string {
  if (file.endsWith(".css")) return text.replace(/\/\*[\s\S]*?\*\//g, "");
  return text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:])\/\/.*$/gm, "$1");
}

function allowGlobalsFallbacks(text: string, file: string): string {
  if (!file.endsWith("globals.css")) return text;
  return text
    .replace(/var\(--app-height,\s*100dvh\)/g, "var(--app-height,LAYOUT)")
    .replace(/--app-height:\s*100dvh/g, "--app-height:LAYOUT");
}

describe("zoom-stable layout units", () => {
  it("does not size UI from 100vw / 100vh", () => {
    const files: string[] = [];
    walk(SRC, files);
    const hits: string[] = [];
    for (const file of files) {
      const rel = path.relative(SRC, file).replaceAll("\\", "/");
      const text = allowGlobalsFallbacks(stripComments(fs.readFileSync(file, "utf8"), file), file);
      for (const { re, msg } of FORBIDDEN) {
        text.split(/\r?\n/).forEach((line, i) => {
          if (re.test(line)) hits.push(`${rel}:${i + 1} ${msg} — ${line.trim()}`);
        });
      }
    }
    expect(hits, hits.join("\n")).toEqual([]);
  });

  it("does not name other panels in product source", () => {
    const files: string[] = [];
    walk(SRC, files, new Set(["zoom-stable-units.test.ts"]));
    const brand = /\b3x-ui\b|\b3xui\b|\bx-ui\b/i;
    const hits: string[] = [];
    for (const file of files) {
      const rel = path.relative(SRC, file).replaceAll("\\", "/");
      fs.readFileSync(file, "utf8")
        .split(/\r?\n/)
        .forEach((line, i) => {
          if (brand.test(line) && !line.includes("@radix-ui")) {
            hits.push(`${rel}:${i + 1} — ${line.trim()}`);
          }
        });
    }
    expect(hits, hits.join("\n")).toEqual([]);
  });
});
