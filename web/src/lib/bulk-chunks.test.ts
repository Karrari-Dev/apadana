import { describe, expect, it } from "vitest";
import { bulkCreatePoolExhausted, bulkJobAccountedFailed, waitForBulkActionJob } from "./bulk-chunks";

describe("bulkCreatePoolExhausted", () => {
  it("is true only when the book itself is full", () => {
    expect(bulkCreatePoolExhausted([{ message: "address pool exhausted" }])).toBe(true);
    expect(bulkCreatePoolExhausted([{ message: "duplicate username" }])).toBe(false);
    expect(bulkCreatePoolExhausted(undefined)).toBe(false);
  });
});

describe("bulkJobAccountedFailed", () => {
  it("adds users the worker never reached to the failed total", () => {
    expect(
      bulkJobAccountedFailed({
        status: "completed",
        target_count: 40,
        processed_count: 12,
        failed_count: 1,
      }),
    ).toBe(28);
  });

  it("stays at the reported failed count when the job finished the list", () => {
    expect(
      bulkJobAccountedFailed({
        status: "completed",
        target_count: 10,
        processed_count: 8,
        failed_count: 2,
      }),
    ).toBe(2);
  });
});

describe("waitForBulkActionJob", () => {
  it("fails fast when the job row is missing", async () => {
    await expect(
      waitForBulkActionJob(
        "gone",
        10,
        "enable",
        async () => ({
          status: "missing",
          target_count: 10,
          processed_count: 0,
          failed_count: 0,
        }),
        () => undefined,
      ),
    ).rejects.toThrow(/lost before it finished/i);
  });

  it("fails fast when status polling returns 404", async () => {
    await expect(
      waitForBulkActionJob(
        "gone",
        10,
        "enable",
        async () => {
          const error = new Error("job not found") as Error & { status: number };
          error.status = 404;
          throw error;
        },
        () => undefined,
      ),
    ).rejects.toThrow(/lost before it finished/i);
  });
});
