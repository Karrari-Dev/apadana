import { describe, expect, it } from "vitest";
import { isGoProductRoute } from "./go-capabilities";

describe("Go panel routes", () => {
  it.each(["/", "/users", "/users/", "/users/12/", "/nodes", "/nodes/", "/resellers", "/resellers/", "/sessions", "/sessions/", "/settings", "/settings/", "/dashboard", "/dashboard/", "/traffic", "/traffic/", "/logs", "/logs/", "/api-keys", "/api-keys/", "/api-docs", "/api-docs/"])(
    "opens %s",
    (path) => {
      expect(isGoProductRoute(path)).toBe(true);
    },
  );

  it.each(["/nodes-extra", "/resellers/1"])(
    "keeps %s on the unavailable page",
    (path) => {
      expect(isGoProductRoute(path)).toBe(false);
    },
  );
});
