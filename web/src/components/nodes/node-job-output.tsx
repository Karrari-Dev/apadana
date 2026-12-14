import type { Ref } from "react";

export function NodeJobOutput({
  outputRef,
  log,
  waiting,
}: {
  outputRef: Ref<HTMLPreElement>;
  log: string;
  waiting: string;
}) {
  return (
    <pre
      ref={outputRef}
      data-node-job-output
      data-panel-readonly-field
      dir="ltr"
      tabIndex={0}
      className="surface-field min-h-28 max-h-[min(calc(var(--app-height)*0.45),22rem)] min-w-0 overflow-auto overscroll-contain whitespace-pre-wrap break-words rounded-xl p-4 text-left font-mono text-xs leading-relaxed text-foreground"
    >
      {log || waiting}
    </pre>
  );
}
