import { describe, expect, it } from "vitest";
import { summarizeBulkCreate } from "./bulk-create-result";

const pending = { user_id: 4, username: "pending", message: "not acknowledged" };
const rejected = { username: "rejected", message: "duplicate username" };
const result = { created: 1, skipped: 0, errors: [pending, rejected], created_user_ids: [3] };

describe("bulk create readiness result", () => {
  it("counts explicit pending and legacy error only once", () => {
    expect(summarizeBulkCreate({ ...result, pending_users: [pending] }))
      .toEqual({ pending: [pending], other: [rejected], made: 2 });
  });
  it("recognizes pending outcomes from older servers", () => {
    expect(summarizeBulkCreate(result)).toEqual({ pending: [pending], other: [rejected], made: 2 });
  });
});
