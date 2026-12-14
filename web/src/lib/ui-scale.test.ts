import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import postcss from "postcss";
import tailwind from "@tailwindcss/postcss";
import { describe, expect, it } from "vitest";

const root = resolve(__dirname, "../..");
const read = (path: string) => readFileSync(resolve(root, path), "utf8");
const plugin = createRequire(import.meta.url)(resolve(root, "postcss-ui-scale.cjs"));

function run(css: string, withPlugin = true) {
  return postcss(withPlugin ? [plugin()] : []).process(css, { from: undefined }).css;
}

const scaled = (n: number) => `calc(${n}px * var(--ui-scale, 1))`;

describe("phone UI scale plugin", () => {
  it("wraps px sizes of scaled properties", () => {
    const out = run(".a { padding: 14px 10px; font-size: 12px; gap: 8px; min-block-size: 44px; border-radius: 15px; }");
    expect(out).toContain(`padding: ${scaled(14)} ${scaled(10)}`);
    expect(out).toContain(`font-size: ${scaled(12)}`);
    expect(out).toContain(`gap: ${scaled(8)}`);
    expect(out).toContain(`min-block-size: ${scaled(44)}`);
    expect(out).toContain(`border-radius: ${scaled(15)}`);
  });

  it("scales px inside minmax, calc and shadows", () => {
    const out = run(".a { grid-template-columns: repeat(auto-fill, minmax(min(100%, 320px), 1fr)); inline-size: calc(100% - 76px); box-shadow: 0 8px 20px red; }");
    expect(out).toContain(`minmax(min(100%, ${scaled(320)}), 1fr)`);
    expect(out).toContain(`calc(100% - ${scaled(76)})`);
    expect(out).toContain(`0 ${scaled(8)} ${scaled(20)} red`);
  });

  it("scales layout custom properties", () => {
    const out = run(":root { --page-pad: 18px; --login-circle: 520px; --apd-neo-card-radius: 22px; --other: 30px; }");
    expect(out).toContain(`--page-pad: ${scaled(18)}`);
    expect(out).toContain(`--login-circle: ${scaled(520)}`);
    expect(out).toContain(`--apd-neo-card-radius: ${scaled(22)}`);
    expect(out).toContain("--other: 30px");
  });

  it("leaves values under 2px, other units and other properties alone", () => {
    const out = run(".a { border: 1px solid red; margin: -1px; inline-size: 1px; padding: 1rem 50%; outline-offset: 2px; transform: translateY(-2px); width: 100px; }");
    expect(out).toContain("border: 1px solid red");
    expect(out).toContain("margin: -1px");
    expect(out).toContain("inline-size: 1px");
    expect(out).toContain("padding: 1rem 50%");
    expect(out).toContain("outline-offset: 2px");
    expect(out).toContain("transform: translateY(-2px)");
    expect(out).toContain(`width: ${scaled(100)}`);
  });

  it("does not rewrite at-rule conditions and is idempotent", () => {
    const once = run("@media (max-width: 480px) { .a { padding: 10px; } }");
    expect(once).toContain("@media (max-width: 480px)");
    expect(run(once)).toBe(once);
  });

  it("control: without the plugin the same CSS keeps raw px", () => {
    const css = ".a { padding: 14px; font-size: 12px; }";
    expect(run(css, false)).toBe(css);
    expect(run(css, false)).not.toContain("--ui-scale");
    expect(run(css, true)).toContain("--ui-scale");
  });

  it("is registered after tailwind in the postcss config", () => {
    const config = read("postcss.config.mjs");
    expect(config).toMatch(/"@tailwindcss\/postcss": \{\},\s*"\.\/postcss-ui-scale\.cjs": \{\}/);
  });

  it("globals.css scales rem and px by 10 percent at phone widths", () => {
    const css = read("src/app/globals.css");
    expect(css).toMatch(/@media \(max-width: 600px\) \{\s*html \{\s*--ui-scale: 0\.9;\s*font-size: 90%;\s*\}\s*\}/);
  });

  it("control: the scale variable is not defined outside the phone media query", () => {
    const css = read("src/app/globals.css").replace(/@media \(max-width: 600px\) \{\s*html \{[^}]*\}\s*\}/, "");
    expect(css).not.toContain("--ui-scale");
  });

  it("no phone media block forces 44 px touch targets", () => {
    const files = [
      "src/app/dashboard/dashboard.module.css",
      "src/app/sessions/sessions.module.css",
      "src/app/nodes/nodes.module.css",
      "src/components/layout/panel-shell.module.css",
      "src/components/users/users.module.css",
    ];
    for (const file of files) {
      const css = read(file);
      for (const block of css.matchAll(/@media \(max-width: 480px\)[^{]*\{([\s\S]*?)\n\}/g)) {
        expect(block[1], file).not.toContain("44px");
      }
    }
  });

  it("control: the 44 px matcher does catch a forcing rule", () => {
    const css = "@media (max-width: 480px) {\n  .a button { min-block-size: 44px; }\n}";
    const blocks = [...css.matchAll(/@media \(max-width: 480px\)[^{]*\{([\s\S]*?)\n\}/g)];
    expect(blocks).toHaveLength(1);
    expect(blocks[0][1]).toContain("44px");
  });
});

const unwrap = (css: string) => css.replace(/calc\((-?[\d.]+(?:e[+-]?\d+)?px) \* var\(--ui-scale, 1\)\)/gi, "$1");
const badJoin = /[\w.%-]calc\(/;
function cssFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(entry => {
    const path = `${dir}/${entry.name}`;
    return entry.isDirectory() ? cssFiles(path) : entry.name.endsWith(".css") ? [path] : [];
  });
}
async function tailwindRound(scale: (css: string) => string) {
  const out = await postcss([tailwind({ optimize: true }), { postcssPlugin: "probe", OnceExit(rootNode) { rootNode.walkDecls(decl => { decl.value = scale(decl.value); }); } }])
    .process('@import "tailwindcss/utilities"; @source inline("rounded-full");', { from: resolve(root, "src/probe.css") });
  return out.css;
}

describe("phone UI scale keeps round shapes round", () => {
  it("leaves the Tailwind rounded-full radius whole", () => {
    const out = run(".dot { border-radius: 3.40282e38px; }");
    expect(out).toContain("border-radius: 3.40282e38px");
    expect(out).not.toMatch(badJoin);
  });

  it("leaves pill radii, percentages and calc(infinity) alone", () => {
    const css = ".a { border-radius: 9999px; } .b { border-radius: 999px; } .c { border-radius: 50%; } .d { border-radius: calc(infinity * 1px); }";
    expect(run(css)).toBe(css);
    expect(run(".e { min-inline-size: 1200px; }")).toContain(`min-inline-size: ${scaled(1200)}`);
  });

  it("only wraps whole px numbers and never part of a number or a name", () => {
    const css = ".a { padding: 1.5e1px .5px 12.5px -14px; margin: var(--gap-12px); inline-size: calc(100% - 1E2px); border-radius: 10px / 20px; }";
    const out = run(css);
    expect(out).not.toMatch(badJoin);
    expect(unwrap(out)).toBe(css);
    expect(out).toContain(`padding: calc(1.5e1px * var(--ui-scale, 1)) .5px ${scaled(12.5)} ${scaled(-14)}`);
    expect(out).toContain("var(--gap-12px)");
    expect(out).toContain(`border-radius: ${scaled(10)} / ${scaled(20)}`);
  });

  it("keeps rounded-full valid after the production Tailwind build", async () => {
    const outWithProp = await postcss([tailwind({ optimize: true }), plugin()])
      .process('@import "tailwindcss/utilities"; @source inline("rounded-full");', { from: resolve(root, "src/probe.css") });
    expect(outWithProp.css).toMatch(/\.rounded-full\s*\{\s*border-radius:\s*3\.40282e38px/);
    expect(outWithProp.css).not.toMatch(badJoin);
  });

  it("control: the old px matcher splits rounded-full into invalid CSS", async () => {
    const naive = (value: string) => value.replace(/(-?\d*\.?\d+)px\b/g, (whole, n) => Math.abs(parseFloat(n)) < 2 ? whole : `calc(${n}px * var(--ui-scale, 1))`);
    const out = await tailwindRound(naive);
    expect(out).toMatch(badJoin);
    expect(out).toContain("3.40282ecalc(38px");
  });

  it("every declaration in the app CSS stays valid and round-trips", () => {
    const files = cssFiles(resolve(root, "src"));
    expect(files.length).toBeGreaterThan(10);
    for (const file of files) {
      const css = readFileSync(file, "utf8");
      const out = run(css);
      expect(out, file).not.toMatch(badJoin);
      expect(unwrap(out), file).toBe(css);
    }
  });
});

