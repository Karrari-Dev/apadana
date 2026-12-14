#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "src");
const palette =
  /(bg|text|border|ring)-(slate|gray|zinc|neutral|stone|red|orange|amber|yellow|green|emerald|teal|cyan|blue|indigo|violet|purple|pink|rose)-[0-9]{2,3}/;
const darkPalette = /dark:(bg|text|border)-[a-z]+-[0-9]{2,3}/;

const hits = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
      continue;
    }
    if (!entry.name.endsWith(".tsx")) continue;
    const text = fs.readFileSync(full, "utf8");
    const lines = text.split(/\r?\n/);
    lines.forEach((line, i) => {
      if (palette.test(line) || darkPalette.test(line)) {
        hits.push(`${path.relative(root, full)}:${i + 1}:${line.trim()}`);
      }
    });
  }
}

walk(root);

if (hits.length) {
  console.error("Raw Tailwind palette classes found:\n" + hits.join("\n"));
  process.exit(1);
}

console.log("check:palette OK — no raw Tailwind palettes in src/**/*.tsx");
