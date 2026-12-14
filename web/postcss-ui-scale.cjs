const PROPS = new RegExp(
  "^(" +
    [
      "font-size",
      "line-height",
      "padding(-[a-z-]+)?",
      "margin(-[a-z-]+)?",
      "gap",
      "row-gap",
      "column-gap",
      "(min-|max-)?(width|height|inline-size|block-size)",
      "border-radius",
      "border-(start|end)-(start|end)-radius",
      "border-spacing",
      "inset(-[a-z-]+)?",
      "top",
      "right",
      "bottom",
      "left",
      "flex",
      "flex-basis",
      "grid-template-(columns|rows)",
      "grid-auto-(columns|rows)",
      "scroll-(padding|margin)(-[a-z-]+)?",
      "box-shadow",
      "text-shadow",
      "--page-pad",
      "--shell-r",
      "--card-r",
      "--(apd-neo|shadow|login|nav-elevation)-[a-z0-9-]+",
    ].join("|") +
    ")$",
);
const PX = /(?<![\w.#-])(-?(?:\d+\.?\d*|\.\d+)(?:e[+-]?\d+)?)px\b/gi;

module.exports = () => ({
  postcssPlugin: "ui-scale",
  Declaration(decl) {
    if (!PROPS.test(decl.prop) || decl.value.includes("--ui-scale")) return;
    const pill = decl.prop.endsWith("radius") ? 999 : Infinity;
    decl.value = decl.value.replace(PX, (whole, n) => {
      const size = Math.abs(parseFloat(n));
      return size < 2 || size >= pill ? whole : `calc(${n}px * var(--ui-scale, 1))`;
    });
  },
});
module.exports.postcss = true;
