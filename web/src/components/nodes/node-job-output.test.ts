import { createElement, createRef } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { NodeJobOutput } from "./node-job-output";

describe("shared node job log", () => {
  it("uses the panel field and keeps command output left-to-right", () => {
    const html = renderToStaticMarkup(createElement(NodeJobOutput, {
      outputRef: createRef<HTMLPreElement>(),
      log: "Installing node <step>",
      waiting: "Waiting for output",
    }));
    expect(html).toContain("surface-field");
    expect(html).toContain('dir="ltr"');
    expect(html).toContain('tabindex="0"');
    expect(html).toContain("Installing node &lt;step&gt;");
    expect(html).not.toContain("Waiting for output");
  });

  it("announces the localized placeholder when no log has arrived", () => {
    const html = renderToStaticMarkup(createElement(NodeJobOutput, {
      outputRef: createRef<HTMLPreElement>(),
      log: "",
      waiting: "Waiting for output",
    }));
    expect(html).toContain("Waiting for output");
  });
});
