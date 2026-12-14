import { describe, expect, it } from "vitest";
import { t } from "@/lib/i18n";
import {
  auditActionLabel,
  eventOperatorHint,
  eventOperatorHintRef,
  sourceLabel,
  translateAuditAction,
  translateSeverity,
  translateSource,
} from "@/lib/logs/labels";

describe("log labels", () => {
  it("maps audit actions and sources through i18n", () => {
    expect(auditActionLabel("auth.login")).toBe(t("en", "logs.auditActions.authLogin"));
    expect(translateAuditAction("auth.login", (key) => t("fa", key))).toBe(
      t("fa", "logs.auditActions.authLogin"),
    );
    expect(sourceLabel("panel")).toBe(t("en", "logs.filters.sourcePanel"));
    expect(translateSource("agent", (key) => t("fa", key))).toBe(t("fa", "logs.filters.sourceAgent"));
    expect(translateSeverity("error", (key) => t("fa", key))).toBe(t("fa", "logs.filters.severityError"));
  });

  it("keeps support-report hints in English", () => {
    const ref = eventOperatorHintRef("collector cycle failed", {});
    expect(ref?.key).toBe("logs.hints.collectorUnreachable");
    expect(eventOperatorHint("collector cycle failed", {})).toBe(t("en", "logs.hints.collectorUnreachable"));
  });
});
