import { describe, expect, it } from "vitest";

import { formatWebuiDateTime, formatWebuiTimeFromEpochSeconds } from "../views/timeFormat";

describe("WebUI time formatting", () => {
  it("formats run timestamps in Asia/Shanghai regardless of browser timezone", () => {
    expect(formatWebuiTimeFromEpochSeconds(Date.UTC(2026, 4, 20, 6, 44, 53) / 1000)).toBe("14:44:53");
  });

  it("formats inventory UTC timestamps in Asia/Shanghai", () => {
    expect(formatWebuiDateTime("2026-05-20T06:43:39.862942+00:00")).toBe("2026-05-20 14:43:39");
  });
});
